package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestIsolatedHostCatalogKeepsOnlyBrokerBackedCustomTools(t *testing.T) {
	s := &Server{}
	rows := []*db.Tool{
		{Key: "safe_command", Kind: "command", Enabled: true, Deferred: true, Agents: []string{"worker"}},
		{Key: "safe_script", Kind: "script", Enabled: true},
		{Key: "host_http", Kind: "http", Enabled: true, Deferred: true},
		{Key: "shell_hint", Kind: "shell", Enabled: true},
		{Key: "global_builtin", Kind: "builtin", Enabled: true},
		{Key: "disabled_command", Kind: "command", Enabled: false},
	}
	tools, deferred := s.isolatedCustomHostTools(rows)
	got := names(tools)
	if len(got) != 2 || got["safe_command"] == nil || got["safe_script"] == nil {
		t.Fatalf("isolated host catalog = %v", got)
	}
	if len(deferred) != 1 || len(deferred["safe_command"]) != 1 || deferred["safe_command"][0] != "worker" {
		t.Fatalf("isolated deferred catalog = %v", deferred)
	}
}

func TestGlobalDomainToolsAreNotInjectedIntoIsolatedTasks(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	defer agent.SetToolResolve(nil)
	var recordFact actool.CoreTool
	ts := agent.NewToolSet(nil, "")
	for _, tool := range ts.WorkerTools() {
		if tool.Name() == "record_fact" {
			recordFact = tool
			break
		}
	}
	if recordFact == nil {
		t.Fatal("record_fact fixture missing")
	}
	registry := map[string]actool.CoreTool{"record_fact": recordFact}
	wireTools(pg, registry, func() bool { return true })
	isolated := names(agent.ToolResolve()(context.Background(), "worker", nil))
	if isolated["record_fact"] != nil {
		t.Fatal("isolated task received global record_fact instance")
	}
	wireTools(pg, registry, func() bool { return false })
	ordinary := names(agent.ToolResolve()(context.Background(), "worker", nil))
	if ordinary["record_fact"] == nil {
		t.Fatal("ordinary mode lost global domain-tool injection")
	}
}

func TestIsolatedHostToolsOmitGlobalCatalog(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()
	manager := &Manager{pg: pg}
	ordinary := &Server{m: manager}
	ordinaryTools, _ := ordinary.hostTools()
	ordinaryNames := names(ordinaryTools)
	for _, key := range []string{"list_tasks", "create_skill", "get_finding_retest_context"} {
		if ordinaryNames[key] == nil {
			t.Fatalf("ordinary host catalog lost %s", key)
		}
	}
	isolated := &Server{m: manager, taskSandboxes: &taskSandboxController{}}
	isolatedTools, deferred := isolated.hostTools()
	isolatedNames := names(isolatedTools)
	for _, key := range []string{"list_tasks", "create_skill", "get_finding_retest_context", "traffic_search"} {
		if isolatedNames[key] != nil {
			t.Fatalf("isolated host catalog retained %s", key)
		}
	}
	for key := range deferred {
		if isolatedNames[key] == nil {
			t.Fatalf("deferred tool %s has no isolated handler", key)
		}
	}
}
