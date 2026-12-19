package config

// WhiteDNS config additions preserved from local patches.

import "time"

func (c ClientConfig) StatsReportInterval() time.Duration {
	if c.StatsReportIntervalSeconds <= 0 {
		return 0
	}
	return time.Duration(c.StatsReportIntervalSeconds * float64(time.Second))
}
