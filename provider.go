package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/domainchief"
)

const (
	providerType = "domainchief-dns"
	accessType   = "domainchief-dns"
)

type accessConfig struct {
	ApiToken setting `json:"apiToken"`
}

func (c accessConfig) validate() error {
	if c.ApiToken == "" {
		return fmt.Errorf("DNS access config requires %s", "apiToken")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	TeamSlug    setting `json:"teamSlug"`
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"DOMAINCHIEF_API_TOKEN":    string(access.ApiToken),
		"DOMAINCHIEF_TEAM_SLUG":    string(opts.TeamSlug),
		"DOMAINCHIEF_HTTP_TIMEOUT": string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["DOMAINCHIEF_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
