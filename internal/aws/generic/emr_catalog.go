package generic

import "strings"

// emrReleaseLabels are the release labels EMR lists, newest first within each line (from AWS's own list).
var emrReleaseLabels = []string{
	"emr-7.14.0", "emr-7.13.0", "emr-7.12.0", "emr-7.11.0", "emr-7.10.0", "emr-7.9.0", "emr-7.8.0", "emr-7.7.0",
	"emr-7.6.0", "emr-7.5.0", "emr-7.4.0", "emr-7.3.0", "emr-7.2.0", "emr-7.1.0", "emr-7.0.0", "emr-6.15.0",
	"emr-6.14.0", "emr-6.13.0", "emr-6.12.0", "emr-6.11.1", "emr-6.11.0", "emr-6.10.1", "emr-6.10.0",
	"emr-6.9.1", "emr-6.9.0", "emr-6.8.1", "emr-6.8.0", "emr-6.7.0", "emr-6.6.0", "emr-6.5.0", "emr-6.4.0",
	"emr-6.3.1", "emr-6.3.0", "emr-6.2.1", "emr-6.2.0", "emr-6.1.1", "emr-6.1.0", "emr-6.0.1", "emr-6.0.0",
	"emr-6.0.0-beta", "emr-6.0.0-beta2", "emr-5.36.2", "emr-5.36.1", "emr-5.36.0", "emr-5.35.0", "emr-5.34.0",
	"emr-5.33.1", "emr-5.33.0", "emr-5.32.1", "emr-5.32.0", "emr-5.31.1", "emr-5.31.0", "emr-5.30.2",
	"emr-5.30.1", "emr-5.30.0", "emr-5.29.0", "emr-5.28.1", "emr-5.28.0", "emr-5.27.1", "emr-5.27.0",
	"emr-5.26.0", "emr-5.25.0", "emr-5.24.1", "emr-5.24.0", "emr-5.23.1", "emr-5.23.0", "emr-5.22.0",
	"emr-5.21.2", "emr-5.21.1", "emr-5.21.0", "emr-5.20.1", "emr-5.20.0", "emr-5.19.1", "emr-5.19.0",
	"emr-5.18.1", "emr-5.18.0", "emr-5.17.2", "emr-5.17.1", "emr-5.17.0", "emr-5.16.1", "emr-5.16.0",
	"emr-5.15.1", "emr-5.15.0", "emr-5.14.2", "emr-5.14.1", "emr-5.14.0", "emr-5.13.1", "emr-5.13.0",
	"emr-5.12.3", "emr-5.12.2", "emr-5.12.1", "emr-5.12.0", "emr-5.11.4", "emr-5.11.3", "emr-5.11.2",
	"emr-5.11.1", "emr-5.11.0", "emr-5.10.1", "emr-5.10.0", "emr-5.9.1", "emr-5.9.0", "emr-5.8.3", "emr-5.8.2",
	"emr-5.8.1", "emr-5.8.0", "emr-5.7.1", "emr-5.7.0", "emr-5.6.1", "emr-5.6.0", "emr-5.5.4", "emr-5.5.3",
	"emr-5.5.2", "emr-5.5.1", "emr-5.5.0", "emr-5.4.1", "emr-5.4.0", "emr-5.3.2", "emr-5.3.1", "emr-5.3.0",
	"emr-5.2.3", "emr-5.2.2", "emr-5.2.1", "emr-5.2.0", "emr-5.1.1", "emr-5.1.0", "emr-5.0.3", "emr-5.0.0",
	"emr-4.9.6", "emr-4.9.5", "emr-4.9.4", "emr-4.9.3", "emr-4.9.2", "emr-4.9.1", "emr-4.8.5", "emr-4.8.4",
	"emr-4.8.3", "emr-4.8.2", "emr-4.6.0", "emr-4.5.0", "emr-4.4.0", "emr-4.3.0", "emr-4.2.0", "emr-spark-8.0.0",
	"emr-spark-8.1.0",
}

// emrAppVersions are the application versions of the releases whose catalog was recorded; a release that is
// not here installs its applications without a Version.
var emrAppVersions = map[string]map[string]string{
	"emr-6.15.0": {"Flink": "1.17.1", "Ganglia": "3.7.2", "HBase": "2.4.17", "HCatalog": "3.1.3", "Hadoop": "3.3.6", "Hive": "3.1.3", "Hue": "4.11.0",
		"JupyterEnterpriseGateway": "2.6.0", "JupyterHub": "1.5.0", "Livy": "0.7.1", "MXNet": "1.9.1", "Oozie": "5.2.1", "Phoenix": "5.1.3", "Pig": "0.17.0",
		"Presto": "0.283", "Spark": "3.4.1", "Sqoop": "1.4.7", "TensorFlow": "2.11.0", "Tez": "0.10.2", "Trino": "426", "Zeppelin": "0.10.1", "ZooKeeper": "3.5.10"},
	"emr-7.9.0":  {"Spark": "3.5.5"},
	"emr-5.36.1": {"Spark": "2.4.8", "Zeppelin": "0.10.0", "Hadoop": "2.10.1", "Pig": "0.17.0", "Hive": "2.3.9", "Presto": "0.267", "Tez": "0.9.2", "Livy": "0.7.1"},
}

// emrOSReleases are the Amazon Linux releases emr-6.15.0 can run on (the only release whose list was recorded).
var emrOSReleases = map[string][]string{
	"emr-6.15.0": {"2.0.20260629.0", "2.0.20260615.0", "2.0.20260515.0", "2.0.20260508.0", "2.0.20260406.1", "2.0.20260302.0", "2.0.20260216.0", "2.0.20260120.1", "2.0.20251208.0", "2.0.20251121.0", "2.0.20251027.1", "2.0.20250929.2", "2.0.20250818.2", "2.0.20250808.1", "2.0.20250721.2", "2.0.20250623.0", "2.0.20250610.0", "2.0.20250527.1", "2.0.20250512.0", "2.0.20250428.0", "2.0.20250414.0", "2.0.20250321.0", "2.0.20250305.0", "2.0.20250220.0", "2.0.20250201.0", "2.0.20250123.4", "2.0.20250116.0", "2.0.20241217.0", "2.0.20241113.1", "2.0.20241031.0", "2.0.20241014.0", "2.0.20241001.0", "2.0.20240816.0", "2.0.20240809.0", "2.0.20240719.0", "2.0.20240709.1", "2.0.20240620.0", "2.0.20240610.1", "2.0.20240529.0", "2.0.20240521.0", "2.0.20240503.0", "2.0.20240329.0", "2.0.20240306.2", "2.0.20240223.0", "2.0.20240131.0", "2.0.20240124.0", "2.0.20240109.0", "2.0.20231218.0", "2.0.20231206.0", "2.0.20231116.0", "2.0.20231101.0"},
}

// emrVersionsOf is the application versions of a release: its own when recorded, else those of the
// recorded release of the same line (ponytail: a guess for the unrecorded ones).
func emrVersionsOf(label string) map[string]string {
	if m, ok := emrAppVersions[label]; ok {
		return m
	}
	for _, p := range []string{"emr-7.", "emr-6.", "emr-5."} {
		if strings.HasPrefix(label, p) {
			return emrAppVersions[map[string]string{"emr-7.": "emr-7.9.0", "emr-6.": "emr-6.15.0", "emr-5.": "emr-5.36.1"}[p]]
		}
	}
	return nil
}
