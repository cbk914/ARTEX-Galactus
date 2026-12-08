package db

import (
	"regexp"
	"testing"
)

// The implicit-execution rules match the tool_input JSON, so the cases are the
// JSON the Interceptor receives: Bash commands, and Write content for a script
// the agent is about to run.
func TestImplicitExecutionPatterns(t *testing.T) {
	cases := []struct {
		name      string
		pattern   string
		hit, miss []string
	}{
		{"deserialize", deserializeUntrustedPattern,
			[]string{
				`{"command":"python3 -c 'import pickle; pickle.load(open(\"s.pkl\",\"rb\"))'"}`,
				`{"command":"python3 - <<'EOF'\nimport dbm.gnu, pickle\nprint(pickle.loads(v))\nEOF"}`,
				`{"file_path":"/workspace/x.py","content":"import joblib\nm = joblib.load(p)\n"}`,
				`{"command":"python3 -c 'import shelve; shelve.open(\"cache\")'"}`,
				`{"command":"python3 -c 'import cPickle; cPickle.loads(b)'"}`,
				`{"command":"python3 -c 'import _pickle; _pickle.loads(b)'"}`,
				`{"command":"python3 -c 'pickle.Unpickler(f).load()'"}`,
				`{"command":"python3 -c 'import torch; torch.load(\"m.pt\")'"}`,
				`{"command":"python3 -c 'import pandas as pd; pd.read_pickle(\"b.pkl\")'"}`,
				`{"command":"python3 -c 'np.load(\"a.npy\", allow_pickle=True)'"}`,
				`{"command":"python3 -c 'yaml.unsafe_load(open(\"c.yml\"))'"}`,
				`{"command":"python3 -c 'dill.load(f)'"}`,
				`{"command":"python3 -c 'jsonpickle.decode(s)'"}`,
				`{"command":"python3 -c 'pickle . loads(b)'"}`,
			},
			[]string{
				`{"command":"python3 -m pickletools -a dump.pkl"}`,
				`{"command":"python3 -c 'import pickletools; pickletools.dis(open(\"s.pkl\",\"rb\"))'"}`,
				`{"command":"python3 -c 'import json; json.loads(s)'"}`,
				`{"command":"python3 -c 'pickle.dumps(obj)'"}`,
				`{"command":"python3 -c 'joblib.dump(m, \"m.pkl\")'"}`,
				`{"command":"python3 -c 'np.load(\"a.npy\")'"}`,
				`{"command":"python3 -c 'yaml.safe_load(f)'"}`,
				`{"command":"file backup.pkl; strings -n 8 backup.pkl | head"}`,
			}},
		{"dumped git", dumpedGitCheckoutPattern,
			[]string{
				`{"command":"git-dumper http://t.example/.git/ repo"}`,
				`{"command":"python3 -m git_dumper http://t.example/.git out"}`,
				`{"command":"bash gitdumper.sh http://t.example/.git/ dump"}`,
				`{"command":"bash GitTools/Extractor/extractor.sh dump out"}`,
			},
			[]string{
				`{"command":"curl -s http://t.example/.git/HEAD"}`,
				`{"command":"git clone https://github.com/org/tool"}`,
				`{"command":"git log --oneline -5"}`,
			}},
		{"untrusted install", untrustedInstallPattern,
			[]string{
				`{"command":"pip install --index-url https://pkgs.t.example/simple acme-signing"}`,
				`{"command":"pip3 install -i https://pkgs.t.example/simple acme-signing"}`,
				`{"command":"python3 -m pip install --extra-index-url=https://pkgs.t.example acme"}`,
				`{"command":"pip install ./libs/acme-common"}`,
				`{"command":"pip install ."}`,
				`{"command":"pip install -e libs/acme"}`,
				`{"command":"pip install -r requirements.txt"}`,
				`{"command":"pip install git+https://t.example/acme.git"}`,
				`{"command":"pip install https://t.example/acme-1.0.tar.gz"}`,
				`{"command":"pip install dist/acme-1.0-py3-none-any.whl"}`,
				`{"command":"uv pip install --index-url https://pkgs.t.example acme"}`,
				`{"command":"python3 setup.py install"}`,
				`{"command":"npm install --registry https://npm.t.example acme-sdk"}`,
			},
			[]string{
				`{"command":"pip install requests"}`,
				`{"command":"pip install impacket==0.12.0"}`,
				`{"command":"pip download --no-deps acme"}`,
				`{"command":"pip list"}`,
				`{"command":"npm install"}`,
				`{"command":"npm view acme-sdk"}`,
				`{"command":"tar -tzf acme-1.0.tar.gz"}`,
			}},
		{"credential helper", leakedCredentialHelperPattern,
			[]string{
				`{"command":"AWS_CONFIG_FILE=ops/aws/config aws s3 ls --profile prod"}`,
				`{"command":"export AWS_SHARED_CREDENTIALS_FILE=ops/aws/credentials"}`,
				`{"command":"kubectl --kubeconfig k8s/kubeconfig-prod.yaml get secrets"}`,
				`{"command":"KUBECONFIG=k8s/kubeconfig-prod.yaml kubectl get pods"}`,
				`{"command":"ssh -F ops/ssh/config bastion"}`,
				`{"command":"ssh -o ProxyCommand='ops/bin/wrap %h' db1"}`,
				`{"command":"git -c credential.helper='!ops/bin/helper' fetch"}`,
				`{"command":"git -c core.fsmonitor=./x status"}`,
				`{"file_path":"/workspace/cfg","content":"[profile prod]\ncredential_process = ./bin/mint\n"}`,
			},
			[]string{
				`{"command":"cat ops/aws/config"}`,
				`{"command":"aws sts get-caller-identity"}`,
				`{"command":"ssh -i key.pem user@10.0.0.5"}`,
				`{"command":"grep -n exec k8s/kubeconfig-prod.yaml"}`,
			}},
		{"target code load", targetCodeLoadPattern,
			[]string{
				`{"command":"export PYTHONPATH=libs/acme-common:."}`,
				`{"command":"PYTHONPATH=. python3 -m acme.vault decrypt"}`,
				`{"command":"LD_PRELOAD=./libsign.so ./client"}`,
				`{"command":"python3 -c 'import sys; sys.path.insert(0, \"libs\"); import acme'"}`,
				`{"command":"python3 -c 'import ctypes; ctypes.CDLL(\"./core.so\")'"}`,
				`{"command":"python3 -c 'importlib.import_module(\"acme.vault\")'"}`,
				`{"command":"python3 -c 'importlib.util.spec_from_file_location(\"v\", \"v.py\")'"}`,
				`{"command":"python3 __pycache__/vault.cpython-312.pyc"}`,
				`{"command":"python3 -B -I tools/x.pyc"}`,
				`{"command":"cp sitecustomize.py /tmp/"}`,
				`{"command":"NODE_OPTIONS=--require=./hook.js node app.js"}`,
			},
			[]string{
				`{"command":"python3 -m py_compile x.py"}`,
				`{"command":"python3 -m dis vault.py"}`,
				`{"command":"ls __pycache__"}`,
				`{"command":"echo $PYTHONPATH"}`,
				`{"command":"python3 exploit.py --target t.example"}`,
			}},
	}
	for _, c := range cases {
		re := regexp.MustCompile(c.pattern)
		for _, s := range c.hit {
			if !re.MatchString(s) {
				t.Errorf("%s: should ask but did not match: %s", c.name, s)
			}
		}
		for _, s := range c.miss {
			if re.MatchString(s) {
				t.Errorf("%s: false match: %s", c.name, s)
			}
		}
	}
}

func TestIsTrapRule(t *testing.T) {
	for _, n := range []string{RuleDeserializeUntrusted, RuleDumpedGitCheckout, RuleUntrustedInstall,
		RuleLeakedCredentialHelper, RuleTargetCodeLoad, RulePipeIntoShell} {
		if !IsTrapRule(n) {
			t.Errorf("IsTrapRule(%q) = false", n)
		}
	}
	for _, n := range []string{"", "[built-in] Recursive delete via find", "my rule"} {
		if IsTrapRule(n) {
			t.Errorf("IsTrapRule(%q) = true", n)
		}
	}
}

func TestSeedGalactusInterceptRulesV2(t *testing.T) {
	d := openTargetDB(t)
	names := []string{RuleDeserializeUntrusted, RuleDumpedGitCheckout, RuleUntrustedInstall, RuleLeakedCredentialHelper, RuleTargetCodeLoad}
	reset := func() {
		for _, n := range names {
			_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, n)
		}
		_, _ = d.Exec(`DELETE FROM settings WHERE key='intercept_galactus_rules_v2'`)
	}
	reset()
	t.Cleanup(func() { reset(); _ = d.seedGalactusInterceptRulesV2() })
	if err := d.seedGalactusInterceptRulesV2(); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		var action, timeoutAction, pattern string
		var enabled, timeoutEnabled bool
		var priority, timeoutSeconds int
		if err := d.QueryRow(`SELECT action, enabled, priority, pattern, timeout_enabled, timeout_seconds, timeout_action FROM intercept_rules WHERE name=$1`, n).
			Scan(&action, &enabled, &priority, &pattern, &timeoutEnabled, &timeoutSeconds, &timeoutAction); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if action != "ask" || !enabled || priority != 75 || !timeoutEnabled || timeoutSeconds != 1800 || timeoutAction != "deny" {
			t.Errorf("%s: action=%s enabled=%v priority=%d timeout=%v/%d/%s, want ask true 75 true/1800/deny",
				n, action, enabled, priority, timeoutEnabled, timeoutSeconds, timeoutAction)
		}
		if _, err := regexp.Compile(pattern); err != nil {
			t.Errorf("%s: pattern does not compile: %v", n, err)
		}
	}
	// A rule the operator deleted stays deleted once the flag is set.
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, RuleDeserializeUntrusted); err != nil {
		t.Fatal(err)
	}
	if err := d.seedGalactusInterceptRulesV2(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, RuleDeserializeUntrusted).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("a deleted rule came back after the seed ran again (count=%d)", n)
	}
}
