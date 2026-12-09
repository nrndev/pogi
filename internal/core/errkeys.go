package core

// jsonMessageKeys says where AWS puts the message of a JSON error for the hand-written services: most use
// "message", some "Message". Key "<service>" is the service's default; "<service>/<Code>" is one error that
// differs. The values come from AWS's recorded errors (aws/aws-emulator-evaluation-suite). A service that
// is not here uses "message". Generated services read the key from their model instead.
var jsonMessageKeys = map[string]string{
	"application-autoscaling":                            "Message",
	"athena":                                             "Message",
	"cloudtrail":                                         "Message",
	"cloudtrail/ValidationException":                     "message",
	"codebuild/AccessDeniedException":                    "Message",
	"codebuild/SerializationException":                   "Message",
	"codepipeline/AccessDeniedException":                 "Message",
	"dynamodb/AccessDeniedException":                     "Message",
	"dynamodb/IdempotentParameterMismatchException":      "Message",
	"dynamodb/SerializationException":                    "Message",
	"dynamodb/TransactionCanceledException":              "Message",
	"ecr/AccessDeniedException":                          "Message",
	"emr/AccessDeniedException":                          "Message",
	"emr/SerializationException":                         "Message",
	"events/AccessDeniedException":                       "Message",
	"glue":                                               "Message",
	"glue/ValidationException":                           "message",
	"kinesis/SerializationException":                     "Message",
	"kms/AccessDeniedException":                          "Message",
	"redshift-data":                                      "Message",
	"resourcegroupstaggingapi":                           "Message",
	"resourcegroupstaggingapi/ValidationException":       "message",
	"secretsmanager":                                     "Message",
	"secretsmanager/ValidationException":                 "message",
	"servicediscovery":                                   "Message",
	"servicediscovery/ValidationException":               "message",
	"sqs/AccessDeniedException":                          "Message",
	"sqs/SerializationException":                         "Message",
	"ssm/AccessDeniedException":                          "Message",
	"ssm/AssociationDoesNotExist":                        "Message",
	"ssm/AutomationDefinitionNotFoundException":          "Message",
	"ssm/AutomationExecutionNotFoundException":           "Message",
	"ssm/DocumentAlreadyExists":                          "Message",
	"ssm/DoesNotExistException":                          "Message",
	"ssm/DuplicateInstanceId":                            "Message",
	"ssm/InvalidActivationId":                            "Message",
	"ssm/InvalidAggregatorException":                     "Message",
	"ssm/InvalidAssociationVersion":                      "Message",
	"ssm/InvalidAutomationSignalException":               "Message",
	"ssm/InvalidAutomationStatusUpdateException":         "Message",
	"ssm/InvalidCommandId":                               "Message",
	"ssm/InvalidDocument":                                "Message",
	"ssm/InvalidDocumentContent":                         "Message",
	"ssm/InvalidFilter":                                  "Message",
	"ssm/InvalidInstanceId":                              "Message",
	"ssm/InvalidNextToken":                               "Message",
	"ssm/InvalidFilterKey":                               "Message",
	"ssm/InvalidInventoryGroupException":                 "Message",
	"ssm/InvalidNotificationConfig":                      "Message",
	"ssm/InvalidParameters":                              "Message",
	"ssm/InvalidResourceId":                              "Message",
	"ssm/InvalidResourceType":                            "Message",
	"ssm/InvalidResultAttributeException":                "Message",
	"ssm/InvalidTypeNameException":                       "Message",
	"ssm/InvocationDoesNotExist":                         "Message",
	"ssm/OpsItemInvalidParameterException":               "Message",
	"ssm/OpsItemNotFoundException":                       "Message",
	"ssm/OpsItemRelatedItemAssociationNotFoundException": "Message",
	"ssm/ResourceDataSyncNotFoundException":              "Message",
	"ssm/ResourceInUseException":                         "Message",
	"ssm/ResourceNotFoundException":                      "Message",
	"ssm/TargetInUseException":                           "Message",
	"ssm/TargetNotConnected":                             "Message",
	"ssm/UnsupportedOperationException":                  "Message",
}

// JSONMessageKey is the member that holds the message of the error code in the JSON error of service.
func JSONMessageKey(service, code string) string {
	if k, ok := jsonMessageKeys[service+"/"+code]; ok {
		return k
	}
	if k, ok := jsonMessageKeys[service]; ok {
		return k
	}
	return "message"
}
