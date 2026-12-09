package autoscaling

import (
	"slices"

	"github.com/nrndev/pogi/internal/core"
)

// Notification is one notification type of a group sent to a topic; AWS lists each type as its own entry.
// pogi stores them and sends nothing.
type Notification struct{ AutoScalingGroupName, NotificationType, TopicARN string }

func (s *Service) putNotification(c *core.Ctx, in *struct {
	AutoScalingGroupName, TopicARN string
	NotificationTypes              []string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.AutoScalingGroupName, "AutoScalingGroup name not found - %s")
	if err != nil {
		return nil, err
	}
	g.Notifications = slices.DeleteFunc(slices.Clone(g.Notifications), func(n Notification) bool {
		return n.TopicARN == in.TopicARN && slices.Contains(in.NotificationTypes, n.NotificationType)
	})
	for _, t := range in.NotificationTypes {
		g.Notifications = append(g.Notifications, Notification{in.AutoScalingGroupName, t, in.TopicARN})
	}
	return nil, nil
}

func (s *Service) deleteNotification(c *core.Ctx, in *struct{ AutoScalingGroupName, TopicARN string }) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, err := s.group(c, in.AutoScalingGroupName, "AutoScalingGroup name not found - %s")
	if err != nil {
		return nil, err
	}
	n := len(g.Notifications)
	g.Notifications = slices.DeleteFunc(slices.Clone(g.Notifications), func(x Notification) bool { return x.TopicARN == in.TopicARN })
	if len(g.Notifications) == n {
		return nil, invalid("Notification Topic not found - Could not find notification configuration for topic %s on group %s", in.TopicARN, in.AutoScalingGroupName)
	}
	return nil, nil
}

func (s *Service) describeNotifications(c *core.Ctx, in *struct {
	AutoScalingGroupNames []string
	MaxRecords            *int
	NextToken             string
}) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Notification{}
	for _, k := range core.SortedKeys(s.st.Groups) {
		g := s.st.Groups[k]
		if g.Account == c.Account && g.Region == c.Region && (len(in.AutoScalingGroupNames) == 0 || slices.Contains(in.AutoScalingGroupNames, g.AutoScalingGroupName)) {
			out = append(out, g.Notifications...)
		}
	}
	return page(out, "NotificationConfigurations", in.MaxRecords, in.NextToken, 50, 100, "The token '%s' is invalid")
}
