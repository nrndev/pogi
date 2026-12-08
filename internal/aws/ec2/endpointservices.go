package ec2

// DescribeVpcEndpointServices: the AWS services a VPC endpoint can reach. The catalog is a fixed list
// of common services, offered in every zone of the region; the real list differs by region.
// ponytail: one list for all regions, add a service here when a workload needs its endpoint.

import (
	"fmt"
	"hash/fnv"
	"slices"

	"github.com/nrndev/pogi/internal/core"
)

// gatewayServices have Gateway endpoints; every other service in endpointCatalog has Interface ones.
var gatewayServices = []string{"s3", "dynamodb"}

var endpointCatalog = []string{"s3", "dynamodb", "ec2", "ec2messages", "ssm", "ssmmessages", "sqs", "sns", "kms", "logs", "monitoring", "events",
	"secretsmanager", "sts", "ecr.api", "ecr.dkr", "ecs", "ecs-agent", "ecs-telemetry", "lambda", "states", "sagemaker.api", "sagemaker.runtime",
	"elasticloadbalancing", "autoscaling", "cloudformation", "kinesis-streams", "kinesis-firehose", "athena", "glue", "execute-api", "codebuild",
	"codecommit", "codepipeline", "config", "elasticfilesystem", "rds", "rds-data", "redshift", "redshift-data", "bedrock", "bedrock-runtime",
	"appstream.api", "appstream.streaming", "access-analyzer", "acm-pcca", "application-autoscaling", "appmesh-envoy-management", "ssm-incidents",
	"transfer", "sagemaker.featurestore-runtime", "servicecatalog", "email-smtp", "textract", "translate", "ebs", "eks", "elasticbeanstalk",
	"guardduty-data", "iot.data", "xray", "airflow.api", "airflow.env", "batch", "storagegateway", "backup", "datasync", "dms", "emr-serverless"}

type endpointService struct {
	AcceptanceRequired     bool     `xml:"acceptanceRequired"`
	AvailabilityZoneIds    []string `xml:"availabilityZoneIdSet>item"`
	AvailabilityZones      []string `xml:"availabilityZoneSet>item"`
	BaseEndpointDnsNames   []string `xml:"baseEndpointDnsNameSet>item"`
	ManagesVpcEndpoints    bool     `xml:"managesVpcEndpoints"`
	Owner                  string   `xml:"owner"`
	PrivateDnsName         string   `xml:"privateDnsName,omitempty"`
	PrivateDnsNameVerified string   `xml:"privateDnsNameVerificationState,omitempty"`
	PrivateDnsNames        []struct {
		PrivateDnsName string `xml:"privateDnsName"`
	} `xml:"privateDnsNameSet>item"`
	ServiceId     string `xml:"serviceId"`
	ServiceName   string `xml:"serviceName"`
	ServiceRegion string `xml:"serviceRegion"`
	ServiceType   []struct {
		ServiceType string `xml:"serviceType"`
	} `xml:"serviceType>item"`
	SupportedIpAddressTypes  []string `xml:"supportedIpAddressTypeSet>item"`
	TagSet                   []Tag    `xml:"tagSet>item"`
	VpcEndpointPolicySupport bool     `xml:"vpcEndpointPolicySupported"`
}

func (e *endpointService) view() (string, *[]Tag, map[string][]string) {
	kind := e.ServiceType[0].ServiceType
	return e.ServiceName, &e.TagSet, map[string][]string{"service-name": {e.ServiceName}, "service-type": {kind}, "owner": {e.Owner}}
}

// endpointServices are the catalog entries for a region, by service name.
func endpointServices(region string) map[string]*endpointService {
	out := map[string]*endpointService{}
	for _, svc := range endpointCatalog {
		name := "com.amazonaws." + region + "." + svc
		h := fnv.New64a()
		h.Write([]byte(name))
		e := &endpointService{Owner: "amazon", ServiceId: fmt.Sprintf("vpce-svc-%017x", h.Sum64()&0xfffffffffffffff), ServiceName: name, ServiceRegion: region,
			VpcEndpointPolicySupport: true, SupportedIpAddressTypes: []string{"ipv4"}, BaseEndpointDnsNames: []string{svc + "." + region + ".vpce.amazonaws.com"}}
		for i, az := range zones(region) {
			e.AvailabilityZones = append(e.AvailabilityZones, az)
			e.AvailabilityZoneIds = append(e.AvailabilityZoneIds, zoneID(az))
			_ = i
		}
		kind := "Interface"
		if slices.Contains(gatewayServices, svc) {
			kind = "Gateway"
		} else {
			e.PrivateDnsName, e.PrivateDnsNameVerified = svc+"."+region+".amazonaws.com", "verified"
			e.PrivateDnsNames = []struct {
				PrivateDnsName string `xml:"privateDnsName"`
			}{{e.PrivateDnsName}}
		}
		e.ServiceType = []struct {
			ServiceType string `xml:"serviceType"`
		}{{kind}}
		out[name] = e
	}
	return out
}

func (s *Service) describeEndpointServices(c *core.Ctx, in *struct {
	ServiceNames []string `query:"ServiceName"`
	Filters      []filter `query:"Filter"`
	MaxResults   *int
}) (any, error) {
	if err := checkFilters(in.Filters, map[string][]string{"service-name": nil, "service-type": nil, "owner": nil}); err != nil {
		return nil, err
	}
	all := endpointServices(c.Region)
	for _, n := range in.ServiceNames {
		if all[n] == nil {
			return nil, core.Errorf(400, "InvalidServiceName", "The Vpc Endpoint Service '%s' does not exist", n)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.reg(c)
	list, _ := describe(r, all, in.ServiceNames, in.Filters, "InvalidServiceName", "Vpc Endpoint Service", (*endpointService).view)
	names := []string{}
	for _, e := range list {
		names = append(names, e.ServiceName)
	}
	return &struct {
		Header
		Names   []string          `xml:"serviceNameSet>item"`
		Details []endpointService `xml:"serviceDetailSet>item"`
	}{Names: names, Details: list}, nil
}
