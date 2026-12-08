package rds

// Option groups: named sets of engine options (MariaDB's audit plugin and the like).
// pogi keeps them as metadata: an option is listed and read back, and nothing in the engine changes.

import (
	"cmp"
	"slices"
	"strings"

	"github.com/nrndev/pogi/internal/core"
)

// OptionGroup is a DB option group.
type OptionGroup struct {
	OptionGroupName                       string
	OptionGroupDescription                string
	EngineName                            string
	MajorEngineVersion                    string
	Options                               []Option `query:",empty"`
	AllowsVpcAndNonVpcInstanceMemberships bool
	VpcId                                 string `json:",omitempty"`
	OptionGroupArn                        string
	Tags                                  []Tag `json:",omitempty" query:"-"`
}

// Option is an option of an option group.
type Option struct {
	OptionName, OptionDescription string
	Persistent, Permanent         bool
	Port                          int                         `json:",omitempty"`
	OptionSettings                []OptionSetting             `query:",empty"`
	VpcSecurityGroupMemberships   []VpcSecurityGroup          `query:",empty"`
	DBSecurityGroupMemberships    []DBSecurityGroupMembership `query:",empty"`
}

// OptionSetting is a setting of an option.
type OptionSetting struct {
	Name, Value, DefaultValue, Description, ApplyType, DataType, AllowedValues string
	IsModifiable, IsCollection                                                 bool
}

// DBSecurityGroupMembership is a DB security group an option is open to.
type DBSecurityGroupMembership struct{ DBSecurityGroupName, Status string }

// optionCatalog lists the options pogi knows, by the engines that offer them.
// ponytail: a short list; an unknown option name is refused. Add rows as needed.
var optionCatalog = []struct {
	name, desc string
	engines    []string
	port       bool
}{
	{"MARIADB_AUDIT_PLUGIN", "MariaDB Audit Plugin", []string{"mysql", "mariadb"}, false},
	{"MEMCACHED", "MySQL Memcached support", []string{"mysql"}, true},
	{"SQLSERVER_BACKUP_RESTORE", "SQL Server - Backup Restore", []string{"sqlserver-ee", "sqlserver-se", "sqlserver-ex", "sqlserver-web"}, false},
	{"TDE", "Transparent Data Encryption", []string{"sqlserver-ee", "sqlserver-se"}, false},
}

// optionCatalogSettings are the settings of the options that have any.
var optionCatalogSettings = map[string][]OptionSetting{
	"MARIADB_AUDIT_PLUGIN": {
		{Name: "SERVER_AUDIT_EVENTS", DefaultValue: "CONNECT,QUERY", Description: "Types of actions to be logged (connect, query, or table)",
			ApplyType: "DYNAMIC", DataType: "STRING", AllowedValues: "CONNECT,QUERY,QUERY_DDL,QUERY_DML,QUERY_DCL,QUERY_DML_NO_SELECT", IsModifiable: true, IsCollection: true},
		{Name: "SERVER_AUDIT_LOGGING", DefaultValue: "ON", Description: "Determines if logging is turned on",
			ApplyType: "DYNAMIC", DataType: "STRING", AllowedValues: "ON"},
		{Name: "SERVER_AUDIT_INCL_USERS", Description: "Include specified users", ApplyType: "DYNAMIC", DataType: "STRING", IsModifiable: true, IsCollection: true},
		{Name: "SERVER_AUDIT_EXCL_USERS", Description: "Exclude specified users", ApplyType: "DYNAMIC", DataType: "STRING", IsModifiable: true, IsCollection: true},
	},
}

func optionEngine(engine string) string {
	for _, p := range []string{"sqlserver-ee", "sqlserver-se", "sqlserver-ex", "sqlserver-web"} {
		if engine == p {
			return p
		}
	}
	return engine
}

func ogARN(c *core.Ctx, name string) string { return c.ARN("rds", "og:"+name) }

// defaultOptionGroups are the groups every account has: one per engine and major version.
func defaultOptionGroups(c *core.Ctx) []*OptionGroup {
	var out []*OptionGroup
	for eng, e := range engines {
		if aurora(eng) {
			continue
		}
		seen := map[string]bool{}
		for _, v := range e.versions {
			m := major(eng, v)
			if seen[m] {
				continue
			}
			seen[m] = true
			name := "default:" + eng + "-" + strings.ReplaceAll(m, ".", "-")
			out = append(out, &OptionGroup{OptionGroupName: name, OptionGroupDescription: "Default option group for " + eng + " " + m,
				EngineName: eng, MajorEngineVersion: m, AllowsVpcAndNonVpcInstanceMemberships: true, OptionGroupArn: ogARN(c, name)})
		}
	}
	return out
}

func ogNotFound(name string) error {
	return core.Errorf(404, "OptionGroupNotFoundFault", "Specified OptionGroupName: %s not found.", name)
}

// optionGroup finds a user's or a default option group; lock held.
func (s *Service) optionGroup(c *core.Ctx, name string) (*OptionGroup, error) {
	if g := s.st.OptionGroups[key(c, strings.ToLower(name))]; g != nil {
		return g, nil
	}
	for _, g := range defaultOptionGroups(c) {
		if g.OptionGroupName == strings.ToLower(name) {
			return g, nil
		}
	}
	return nil, ogNotFound(name)
}

type optionGroupInput struct {
	OptionGroupName, EngineName, MajorEngineVersion, OptionGroupDescription, Marker string
	SourceOptionGroupIdentifier, TargetOptionGroupIdentifier                        string
	TargetOptionGroupDescription                                                    string
	MaxRecords                                                                      int
	ApplyImmediately                                                                bool
	OptionsToInclude                                                                []struct {
		OptionName     string
		Port           int
		OptionSettings []OptionSetting
	}
	OptionsToRemove []string
	Tags            []Tag
}

func (s *Service) createOptionGroup(c *core.Ctx, in *optionGroupInput) (any, error) {
	return s.addOptionGroup(c, in.OptionGroupName, in.OptionGroupDescription, in.EngineName, in.MajorEngineVersion, in.Tags, nil)
}

// addOptionGroup stores a new option group (created or copied).
func (s *Service) addOptionGroup(c *core.Ctx, name, desc, engine, mv string, tags []Tag, opts []Option) (any, error) {
	if err := ValidID("OptionGroupName", name, 255); err != nil {
		return nil, err
	}
	if _, ok := engines[engine]; !ok || aurora(engine) {
		return nil, invalid("Invalid DB engine: %s", engine)
	}
	if mv == "" || desc == "" {
		return nil, invalid("The parameter %s must be provided and must not be blank.", cmp.Or(map[bool]string{true: "MajorEngineVersion"}[mv == ""], "OptionGroupDescription"))
	}
	name = strings.ToLower(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.OptionGroups[key(c, name)] != nil || strings.HasPrefix(name, "default:") {
		return nil, core.Errorf(400, "OptionGroupAlreadyExistsFault", "An option group named %s already exists.", name)
	}
	g := &OptionGroup{OptionGroupName: name, OptionGroupDescription: desc, EngineName: engine, MajorEngineVersion: mv,
		AllowsVpcAndNonVpcInstanceMemberships: len(opts) == 0, OptionGroupArn: ogARN(c, name), Options: opts, Tags: AddTags(nil, tags)}
	s.st.OptionGroups[key(c, name)] = g
	return map[string]any{"OptionGroup": g}, nil
}

func (s *Service) copyOptionGroup(c *core.Ctx, in *optionGroupInput) (any, error) {
	s.mu.Lock()
	src, err := s.optionGroup(c, in.SourceOptionGroupIdentifier)
	var g OptionGroup
	if err == nil {
		g = *src
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.addOptionGroup(c, in.TargetOptionGroupIdentifier, in.TargetOptionGroupDescription, g.EngineName, g.MajorEngineVersion, in.Tags, slices.Clone(g.Options))
}

func (s *Service) describeOptionGroups(c *core.Ctx, in *optionGroupInput) (any, error) {
	if in.MajorEngineVersion != "" && in.EngineName == "" {
		return nil, combo("If MajorEngineVersion is specified, then EngineName must also be specified.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*OptionGroup
	if in.OptionGroupName != "" {
		g, err := s.optionGroup(c, in.OptionGroupName)
		if err != nil {
			return nil, err
		}
		list = append(list, g)
	} else {
		for k, g := range s.st.OptionGroups {
			if mine(c, k) {
				list = append(list, g)
			}
		}
		list = append(list, defaultOptionGroups(c)...)
	}
	list = slices.DeleteFunc(list, func(g *OptionGroup) bool {
		return in.EngineName != "" && g.EngineName != in.EngineName || in.MajorEngineVersion != "" && g.MajorEngineVersion != in.MajorEngineVersion
	})
	list, marker := Page(list, func(g *OptionGroup) string { return g.OptionGroupName }, in.Marker, in.MaxRecords)
	return map[string]any{"OptionGroupsList": L(list), "Marker": marker}, nil
}

func (s *Service) modifyOptionGroup(c *core.Ctx, in *optionGroupInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.st.OptionGroups[key(c, strings.ToLower(in.OptionGroupName))]
	if g == nil {
		if _, err := s.optionGroup(c, in.OptionGroupName); err != nil {
			return nil, err
		}
		return nil, core.Errorf(400, "InvalidOptionGroupStateFault", "The option group %s is a default group and cannot be modified.", in.OptionGroupName)
	}
	if len(in.OptionsToInclude) == 0 && len(in.OptionsToRemove) == 0 {
		return nil, invalid("At least one option must be added, modified, or removed.")
	}
	next := slices.Clone(g.Options)
	for _, name := range in.OptionsToRemove {
		n := len(next)
		next = slices.DeleteFunc(next, func(o Option) bool { return strings.EqualFold(o.OptionName, name) })
		if len(next) == n {
			return nil, invalid("Option %s not found in option group %s", name, g.OptionGroupName)
		}
	}
	for _, add := range in.OptionsToInclude {
		var known bool
		o := Option{OptionName: strings.ToUpper(add.OptionName), Port: add.Port}
		for _, k := range optionCatalog {
			if k.name == o.OptionName && slices.Contains(k.engines, optionEngine(g.EngineName)) {
				known, o.OptionDescription = true, k.desc
			}
		}
		if !known {
			return nil, invalid("Invalid option name %s for engine %s", add.OptionName, g.EngineName)
		}
		o.OptionSettings = slices.Clone(optionCatalogSettings[o.OptionName])
		for _, set := range add.OptionSettings {
			i := slices.IndexFunc(o.OptionSettings, func(x OptionSetting) bool { return x.Name == set.Name })
			if i < 0 {
				return nil, invalid("Invalid option setting %s for option %s", set.Name, o.OptionName)
			}
			o.OptionSettings[i].Value = set.Value
		}
		for i := range o.OptionSettings {
			o.OptionSettings[i].Value = cmp.Or(o.OptionSettings[i].Value, o.OptionSettings[i].DefaultValue)
		}
		if j := slices.IndexFunc(next, func(x Option) bool { return x.OptionName == o.OptionName }); j >= 0 {
			next[j] = o
		} else {
			next = append(next, o)
		}
	}
	g.Options = next
	g.AllowsVpcAndNonVpcInstanceMemberships = len(next) == 0
	return map[string]any{"OptionGroup": g}, nil
}

func (s *Service) deleteOptionGroup(c *core.Ctx, in *optionGroupInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := strings.ToLower(in.OptionGroupName)
	if s.st.OptionGroups[key(c, name)] == nil {
		if _, err := s.optionGroup(c, name); err != nil {
			return nil, err
		}
		return nil, core.Errorf(400, "InvalidOptionGroupStateFault", "The option group %s is a default group and cannot be deleted.", name)
	}
	for k, i := range s.st.Instances {
		if mine(c, k) && len(i.OptionGroupMemberships) > 0 && i.OptionGroupMemberships[0].OptionGroupName == name {
			return nil, core.Errorf(400, "InvalidOptionGroupStateFault", "The option group '%s' cannot be deleted because it is in use.", name)
		}
	}
	delete(s.st.OptionGroups, key(c, name))
	return nil, nil
}

// OptionGroupOption is an option an engine offers.
type OptionGroupOption struct {
	Name, Description, EngineName, MajorEngineVersion string
	PortRequired, Persistent, Permanent, VpcOnly      bool
	OptionGroupOptionSettings                         []OptionGroupOptionSetting
}

// OptionGroupOptionSetting is a setting of an offered option.
type OptionGroupOptionSetting struct {
	SettingName, SettingDescription, DefaultValue, ApplyType, AllowedValues string
	IsModifiable, IsRequired                                                bool
}

func (s *Service) describeOptionGroupOptions(c *core.Ctx, in *optionGroupInput) (any, error) {
	if in.EngineName == "" {
		return nil, invalid("The parameter EngineName must be provided and must not be blank.")
	}
	var list []OptionGroupOption
	for _, k := range optionCatalog {
		if !slices.Contains(k.engines, optionEngine(in.EngineName)) {
			continue
		}
		o := OptionGroupOption{Name: k.name, Description: k.desc, EngineName: in.EngineName, MajorEngineVersion: in.MajorEngineVersion, PortRequired: k.port}
		for _, st := range optionCatalogSettings[k.name] {
			o.OptionGroupOptionSettings = append(o.OptionGroupOptionSettings, OptionGroupOptionSetting{st.Name, st.Description, st.DefaultValue, st.ApplyType, st.AllowedValues, st.IsModifiable, false})
		}
		list = append(list, o)
	}
	list, marker := Page(list, func(o OptionGroupOption) string { return o.Name }, in.Marker, in.MaxRecords)
	return map[string]any{"OptionGroupOptions": L(list), "Marker": marker}, nil
}
