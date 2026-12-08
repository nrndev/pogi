package ssm

// awsInventory are the inventory types AWS defines: name, schema version and attributes ("Name" is a string,
// "Name:N" a number). GetInventorySchema lists them and the inventory filters check attribute names against them.
var awsInventory = []struct{ Type, Version, Attrs string }{
	{"AWS:AWSComponent", "1.0", "Name,ApplicationType,Publisher,Version,InstalledTime,Architecture,URL"},
	{"AWS:Application", "1.1", "Name,ApplicationType,Publisher,Version,Release,Epoch,InstalledTime,Architecture,URL,Summary,PackageId"},
	{"AWS:ComplianceItem", "1.1", "ComplianceType,ExecutionId,ExecutionType,ExecutionTime,Id,Title,Status,Severity,DocumentName,DocumentVersion,Classification,PatchBaselineId,PatchSeverity,PatchState,PatchGroup,InstalledTime,InstallOverrideList,DetailedText,DetailedLink,CVEIds,DocumentExecutionTime"},
	{"AWS:File", "1.0", "Name,Size,Description,FileVersion,InstalledDate,ModificationTime,LastAccessTime,ProductName,InstalledDir,ProductLanguage,CompanyName,ProductVersion"},
	{"AWS:InstanceDetailedInformation", "1.0", "CPUModel,CPUCores:N,CPUs:N,CPUSpeedMHz:N,CPUSockets:N,CPUHyperThreadEnabled,OSServicePack,KernelVersion"},
	{"AWS:InstanceInformation", "1.1", "AgentType,AgentVersion,ComputerName,IamRole,InstanceId,IpAddress,PlatformName,PlatformType,PlatformVersion,ResourceType,AgentStatus,InstanceStatus,SourceType,SourceId,SourceLocation,AvailabilityZone,AvailabilityZoneId"},
	{"AWS:Network", "1.0", "Name,SubnetMask,Gateway,DHCPServer,DNSServer,MacAddress,IPV4,IPV6"},
	{"AWS:PatchCompliance", "1.0", "Title,KBId,Classification,Severity,State,InstalledTime"},
	{"AWS:PatchSummary", "1.0", "PatchGroup,BaselineId,SnapshotId,OwnerInformation,InstalledCount:N,InstalledPendingRebootCount:N,InstalledOtherCount:N,InstalledRejectedCount:N,NotApplicableCount:N,UnreportedNotApplicableCount:N,MissingCount:N,FailedCount:N,AvailableSecurityUpdateCount:N,OperationType,OperationStartTime,OperationEndTime,InstallOverrideList,RebootOption,LastNoRebootInstallOperationTime,ExecutionId,NonCompliantSeverity,SecurityNonCompliantCount:N,CriticalNonCompliantCount:N,OtherNonCompliantCount:N"},
	{"AWS:ResourceGroup", "1.0", "Name,Arn"},
	{"AWS:Service", "1.0", "Name,DisplayName,ServiceType,Status,DependentServices,ServicesDependedOn,StartType"},
	{"AWS:Tag", "1.0", "Key,Value"},
	{"AWS:WindowsRegistry", "1.0", "KeyPath,ValueName,ValueType,Value"},
	{"AWS:WindowsRole", "1.0", "Name,DisplayName,Path,FeatureType,DependsOn,Description,Installed,InstalledState,SubFeatures,ServerComponentDescriptor,Parent"},
	{"AWS:WindowsUpdate", "1.0", "HotFixId,Description,InstalledTime,InstalledBy"},
}
