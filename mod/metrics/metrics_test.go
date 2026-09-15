package metrics

import (
	"fmt"
	"testing"
)

func TestMetricHostnameNormalizesAndBoundsCardinality(t *testing.T) {
	handler := NewMetricsHandler(nil)

	if got := handler.metricHostname("Example.COM:443"); got != "example.com" {
		t.Fatalf("metricHostname() = %q, want %q", got, "example.com")
	}
	if got := handler.metricHostname(" "); got != unknownHostname {
		t.Fatalf("metricHostname() = %q, want %q", got, unknownHostname)
	}

	for i := 0; i < maxMetricHostnames+20; i++ {
		handler.metricHostname(fmt.Sprintf("scanner-%d.example", i))
	}
	if got := len(handler.hostnames); got != maxMetricHostnames {
		t.Fatalf("tracked hostnames = %d, want %d", got, maxMetricHostnames)
	}
	if got := handler.metricHostname("one-more-scanner.example"); got != otherHostname {
		t.Fatalf("overflow hostname = %q, want %q", got, otherHostname)
	}
}
