package metrics

// Since I couldn't find documentation for how crowdsec handles metrics, I used
// https://github.com/crowdsecurity/cs-firewall-bouncer/blob/main/pkg/metrics/metrics.go
// as a reference implementation.
// Both it, and this repo, are licensed under the MIT license, so this is fine.

import (
	"net"
	"strings"
	"sync"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/go-cs-lib/ptr"
	"github.com/prometheus/client_golang/prometheus"
	io_prometheus_client "github.com/prometheus/client_model/go"
	"github.com/sirupsen/logrus"
)

type metricName string
type MetricUnit string

const (
	DROPPED_REQUESTS   metricName = "zoraxy_bouncer_blocked_requests"
	PROCESSED_REQUESTS metricName = "zoraxy_bouncer_processed_requests"

	// Keep metric cardinality bounded. The hostname ultimately comes from an
	// incoming Host header, so it must not create an unbounded Prometheus series.
	maxMetricHostnames = 128
	otherHostname      = "other"
	unknownHostname    = "unknown"
)

// NOTE: Currently, all metrics are treated as absolute counts.
type Metric struct {
	Name         string
	Unit         string
	Counter      *prometheus.CounterVec
	LabelKeys    []string
	LastValueMap map[string]float64 // keep last value to send deltas -- nil if absolute
	KeyFunc      func(labels []*io_prometheus_client.LabelPair) string
}

type metricMap map[metricName]*Metric

func (m metricMap) MustRegisterAll() {
	for _, met := range m {
		prometheus.MustRegister(met.Counter)
	}
}

var Map = metricMap{
	DROPPED_REQUESTS: {
		Name: "dropped",
		Unit: "request",
		Counter: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: string(DROPPED_REQUESTS),
			Help: "Denotes the total number of requests dropped by the Zoraxy bouncer",
		}, []string{"hostname"}),
		LabelKeys:    []string{"hostname"},
		LastValueMap: make(map[string]float64),
		KeyFunc: func(labels []*io_prometheus_client.LabelPair) string {
			return getLabelValue(labels, "hostname")
		},
	},
	PROCESSED_REQUESTS: {
		Name: "processed",
		Unit: "request",
		Counter: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: string(PROCESSED_REQUESTS),
			Help: "Denotes the total number of requests processed by the Zoraxy bouncer",
		}, []string{"hostname"}),
		LabelKeys:    []string{"hostname"},
		LastValueMap: make(map[string]float64),
		KeyFunc: func(labels []*io_prometheus_client.LabelPair) string {
			return getLabelValue(labels, "hostname")
		},
	},
}

func getLabelValue(labels []*io_prometheus_client.LabelPair, key string) string {
	for _, label := range labels {
		if label.GetName() == key {
			return label.GetValue()
		}
	}

	return ""
}

type MetricsHandler struct {
	Lock      sync.RWMutex
	logger    *logrus.Logger
	hostnames map[string]struct{}
}

func NewMetricsHandler(logger *logrus.Logger) *MetricsHandler {
	// Initialization logic for MetricsHandler if needed
	mh := &MetricsHandler{
		logger:    logger,
		Lock:      sync.RWMutex{},
		hostnames: make(map[string]struct{}),
	}

	return mh
}

// metricHostname normalizes a hostname and limits the number of label values.
// It must be called while mh.Lock is held for writing.
func (mh *MetricsHandler) metricHostname(rawHostname string) string {
	hostname := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawHostname)), ".")
	if host, _, err := net.SplitHostPort(hostname); err == nil {
		hostname = host
	}
	if hostname == "" {
		return unknownHostname
	}
	if hostname == otherHostname {
		return otherHostname
	}
	if _, exists := mh.hostnames[hostname]; exists {
		return hostname
	}
	if len(mh.hostnames) >= maxMetricHostnames {
		return otherHostname
	}
	mh.hostnames[hostname] = struct{}{}
	return hostname
}

func (mh *MetricsHandler) MarkRequestDropped(hostname string, decision *models.Decision) {
	mh.Lock.Lock()
	defer mh.Lock.Unlock()

	hostname = mh.metricHostname(hostname)
	Map[DROPPED_REQUESTS].Counter.With(prometheus.Labels{"hostname": hostname}).Inc()
}

func (mh *MetricsHandler) MarkRequestProcessed(hostname string) {
	mh.Lock.Lock()
	defer mh.Lock.Unlock()

	hostname = mh.metricHostname(hostname)
	Map[PROCESSED_REQUESTS].Counter.With(prometheus.Labels{"hostname": hostname}).Inc()
}

// MetricsUpdater receives a metrics struct with basic data and populates it with the current metrics.
func (mh *MetricsHandler) MetricsUpdater(met *models.RemediationComponentsMetrics, updateInterval time.Duration) {
	// Implementation goes here
	mh.logger.Debug("Updating metrics...")

	mh.Lock.RLock()
	defer mh.Lock.RUnlock()

	// Most of the common fields are set automatically by the metrics provider
	// We only need to care about the metrics themselves

	promMetrics, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		mh.logger.Errorf("unable to gather prometheus metrics: %s", err)
		return
	}

	met.Metrics = append(met.Metrics, &models.DetailedMetrics{
		Meta: &models.MetricsMeta{
			UtcNowTimestamp:   ptr.Of(time.Now().Unix()),
			WindowSizeSeconds: ptr.Of(int64(updateInterval.Seconds())),
		},
		Items: make([]*models.MetricsDetailItem, 0),
	})

	for _, pm := range promMetrics {
		cfg, ok := Map[metricName(pm.GetName())]
		if !ok {
			mh.logger.Debugf("unknown metric %s, skipping", pm.GetName())
			continue
		}

		for _, metric := range pm.GetMetric() {
			labels := metric.GetLabel()
			counterValue := metric.GetCounter().GetValue()

			labelMap := make(map[string]string)
			for _, key := range cfg.LabelKeys {
				labelMap[key] = getLabelValue(labels, key)
			}

			valueToReport := counterValue
			if cfg.LastValueMap == nil {
				// always send absolute values
				mh.logger.Debugf("Sending %s for %+v %f", cfg.Name, labelMap, valueToReport)
			} else {
				// the final value to send must be relative, and never negative
				// because the firewall counter may have been reset since last collection.
				key := cfg.KeyFunc(labels)

				// no need to guard access to LastValueMap, as we are in the main thread -- it's
				// the gauge that is updated by the requests
				valueToReport = counterValue - cfg.LastValueMap[key]

				if valueToReport < 0 {
					valueToReport = -valueToReport

					mh.logger.Warningf("metric value for %s %+v is negative, assuming external counter was reset", cfg.Name, labelMap)
				}

				cfg.LastValueMap[key] = counterValue
				mh.logger.Debugf("Sending %s for %+v %f | current value: %f | previous value: %f", cfg.Name, labelMap, valueToReport, counterValue, cfg.LastValueMap[key])
			}

			met.Metrics[0].Items = append(met.Metrics[0].Items, &models.MetricsDetailItem{
				Name:   ptr.Of(cfg.Name),
				Value:  &valueToReport,
				Labels: labelMap,
				Unit:   ptr.Of(cfg.Unit),
			})
		}
	}
}
