// Package policy decides whether an authenticated caller may invoke a tool,
// and how often.
package policy

import (
	"fmt"
	"time"
)

// Rule grants or refuses tools to the callers it selects.
type Rule struct {
	// Agents selects callers by agent identity. Required.
	Agents []string
	// Users narrows the rule to these end users. Empty means any user.
	Users []string
	// Upstreams narrows the rule to these upstream names. Empty means any.
	Upstreams []string
	Allow     []string
	Deny      []string
}

// Config is the policy section of the configuration.
type Config struct {
	// DefaultAllow decides calls that no rule mentions.
	DefaultAllow bool
	Rules        []Rule
	PerAgent     *Limit
	PerUser      *Limit
	PerAgentTool *Limit
}

// Denial reasons. They are recorded in the audit log and used as a metric
// label, so they are a fixed set.
const (
	ReasonToolDenied     = "tool_denied"
	ReasonToolNotAllowed = "tool_not_allowed"
	ReasonRateAgent      = "rate_limit_agent"
	ReasonRateUser       = "rate_limit_user"
	ReasonRateAgentTool  = "rate_limit_agent_tool"
)

// Decision is the result of a policy check.
type Decision struct {
	Allowed    bool
	Reason     string
	RetryAfter time.Duration
}

var allowed = Decision{Allowed: true}

// Engine evaluates the policy. It is safe for concurrent use.
type Engine struct {
	cfg       Config
	agent     *Limiter
	user      *Limiter
	agentTool *Limiter
}

// New validates cfg and returns an Engine. now is the clock used for rate
// limiting.
func New(cfg Config, now func() time.Time) (*Engine, error) {
	for i, r := range cfg.Rules {
		if len(r.Agents) == 0 {
			return nil, fmt.Errorf("policy: rule %d: agents must not be empty", i)
		}
		if len(r.Allow) == 0 && len(r.Deny) == 0 {
			return nil, fmt.Errorf("policy: rule %d: needs an allow or a deny list", i)
		}
		for _, list := range [][]string{r.Agents, r.Users, r.Upstreams, r.Allow, r.Deny} {
			if err := validatePatterns(list); err != nil {
				return nil, fmt.Errorf("policy: rule %d: %w", i, err)
			}
		}
	}
	e := &Engine{cfg: cfg}
	var err error
	if e.agent, err = newOptionalLimiter(cfg.PerAgent, now); err != nil {
		return nil, fmt.Errorf("policy: per_agent rate limit: %w", err)
	}
	if e.user, err = newOptionalLimiter(cfg.PerUser, now); err != nil {
		return nil, fmt.Errorf("policy: per_user rate limit: %w", err)
	}
	if e.agentTool, err = newOptionalLimiter(cfg.PerAgentTool, now); err != nil {
		return nil, fmt.Errorf("policy: per_agent_tool rate limit: %w", err)
	}
	return e, nil
}

func newOptionalLimiter(l *Limit, now func() time.Time) (*Limiter, error) {
	if l == nil {
		return nil, nil
	}
	return NewLimiter(*l, now)
}

// RestrictsTools reports whether any call could be refused, which is when
// tools/list responses need filtering.
func (e *Engine) RestrictsTools() bool {
	return !e.cfg.DefaultAllow || len(e.cfg.Rules) > 0
}

// CheckTool decides a tool call. Among the rules that select the caller, any
// matching deny wins over any matching allow; a call no rule mentions falls
// back to the default.
func (e *Engine) CheckTool(agent, user, upstream, tool string) Decision {
	matchedAllow := false
	for _, r := range e.cfg.Rules {
		if !matchAny(r.Agents, agent) {
			continue
		}
		if len(r.Users) > 0 && !matchAny(r.Users, user) {
			continue
		}
		if len(r.Upstreams) > 0 && !matchAny(r.Upstreams, upstream) {
			continue
		}
		if matchAny(r.Deny, tool) {
			return Decision{Reason: ReasonToolDenied}
		}
		if matchAny(r.Allow, tool) {
			matchedAllow = true
		}
	}
	if matchedAllow || e.cfg.DefaultAllow {
		return allowed
	}
	return Decision{Reason: ReasonToolNotAllowed}
}

// CheckRequestRate applies the per-agent and per-user limits, which count
// every message regardless of method.
func (e *Engine) CheckRequestRate(agent, user string) Decision {
	if e.agent != nil {
		if ok, retry := e.agent.Allow(agent); !ok {
			return Decision{Reason: ReasonRateAgent, RetryAfter: retry}
		}
	}
	if e.user != nil {
		if ok, retry := e.user.Allow(user); !ok {
			return Decision{Reason: ReasonRateUser, RetryAfter: retry}
		}
	}
	return allowed
}

// CheckToolRate applies the per-agent-and-tool limit. Call it only for tool
// calls that policy already allowed, so that refused tool names never create
// limiter state.
func (e *Engine) CheckToolRate(agent, upstream, tool string) Decision {
	if e.agentTool == nil {
		return allowed
	}
	if ok, retry := e.agentTool.Allow(agent + "\x00" + upstream + "\x00" + tool); !ok {
		return Decision{Reason: ReasonRateAgentTool, RetryAfter: retry}
	}
	return allowed
}
