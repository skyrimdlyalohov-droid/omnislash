package daemon

import (
	"strings"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func newProbeJob(name, probeName string) JobConfig {
	return JobConfig{
		Name:   name,
		Target: TargetConfig{Addr: "lab.test:443", Host: "lab.test", Path: "/api/orders/42"},
		Probe:  probeName,
		TLS:    "h1",
	}
}

func TestValidateNewSingleAccountProbes(t *testing.T) {
	t.Setenv(probe.OOBHostEnv, "oob.example.test")

	wcd := newProbeJob("wcd", "wcd-path-delimiter")
	wcd.WCDDelimiters = []string{".css", ";.ico"}

	schema := newProbeJob("schema", "error-schema-miner")
	schema.SchemaSeeds = []string{"debug", "expand"}

	idor := newProbeJob("idor", "idor-entropy-diff")
	idor.IDORObjectID = "42"

	binary := newProbeJob("binary", "h2-binary-smuggle")
	binary.TLS = "h2"
	binary.H2BinaryModes = []string{"h2.cl", "H2.TE"}
	binary.H2BinaryPseudoTarget = "authority"
	binary.OOB = true

	cache := newProbeJob("cache", "cache-poison")
	cache.Path = "/api/orders/42"

	for _, job := range []JobConfig{wcd, schema, idor, binary, cache} {
		if err := testConfig(job).Validate(); err != nil {
			t.Fatalf("job %q rejected: %v", job.Name, err)
		}
	}
}

func TestValidateNewProbeOptionsRejectsUnsafeConfig(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*JobConfig)
		want   string
	}{
		{"h2 mode", func(j *JobConfig) {
			j.Probe = "h2-binary-smuggle"
			j.TLS = "h2"
			j.H2BinaryModes = []string{"h2.bogus"}
		}, "invalid h2 binary mode"},
		{"h2 transport", func(j *JobConfig) { j.Probe = "h2-binary-smuggle" }, "requires tls=h2"},
		{"h2 pseudo", func(j *JobConfig) { j.Probe = "h2-binary-smuggle"; j.TLS = "h2"; j.H2BinaryPseudoTarget = "cookie" }, "invalid h2 binary pseudo target"},
		{"idor id", func(j *JobConfig) { j.Probe = "idor-entropy-diff" }, "idor_object_id is required"},
		{"wcd crlf", func(j *JobConfig) { j.Probe = "wcd-path-delimiter"; j.WCDDelimiters = []string{".css\r\nX: y"} }, "invalid wcd delimiter"},
		{"schema seed", func(j *JobConfig) { j.Probe = "error-schema-miner"; j.SchemaSeeds = []string{"a b"} }, "invalid schema seed"},
		{"mass field", func(j *JobConfig) {
			j.Probe = "idor-entropy-diff"
			j.IDORObjectID = "42"
			j.IDORMassFields = []string{"x=y"}
		}, "invalid idor mass field"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			job := newProbeJob("bad", "gadget")
			tc.mutate(&job)
			err := testConfig(job).Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateOOBRequiresCollisionDomain(t *testing.T) {
	t.Setenv(probe.OOBHostEnv, "")
	job := newProbeJob("oob", "wcd-path-delimiter")
	job.OOB = true
	err := testConfig(job).Validate()
	if err == nil || !strings.Contains(err.Error(), probe.OOBHostEnv) {
		t.Fatalf("error = %v, want %s requirement", err, probe.OOBHostEnv)
	}
}

func TestValidateOnlineJobNewProbes(t *testing.T) {
	t.Setenv(probe.OOBHostEnv, "oob.example.test")
	binary := newProbeJob("binary", "h2-binary-smuggle")
	binary.TLS = "h2"
	binary.H2BinaryModes = []string{"h2.te"}
	binary.OOB = true
	if err := validateOnlineJob(&binary); err != nil {
		t.Fatalf("online h2 binary job rejected: %v", err)
	}
	binary.H2BinaryModes = []string{"nope"}
	if err := validateOnlineJob(&binary); err == nil || !strings.Contains(err.Error(), "invalid h2 binary mode") {
		t.Fatalf("online invalid mode accepted: %v", err)
	}
}

func TestBuildNewProbeOptionPropagation(t *testing.T) {
	t.Setenv(probe.OOBHostEnv, "oob.example.test")
	verify := false

	wcd := newProbeJob("wcd", "wcd-path-delimiter")
	wcd.WCDDelimiters = []string{".css"}
	wcd.WCDVerify = &verify
	wcd.WCDThreshold = 0.03
	wcd.Count = 9
	wcd.OOB = true

	schema := newProbeJob("schema", "error-schema-miner")
	schema.Method = "POST"
	schema.SchemaSeeds = []string{"debug"}
	schema.SchemaMaxFields = 3
	schema.SchemaMaxRequests = 6
	schema.OOB = true

	idor := newProbeJob("idor", "idor-entropy-diff")
	idor.IDORObjectID = "42"
	idor.IDORMassFields = []string{"is_admin"}
	idor.IDORAllowWrite = true
	idor.IDORMaxPairs = 2
	idor.IDORThreshold = 0.05
	idor.OOB = true

	binary := newProbeJob("binary", "h2-binary-smuggle")
	binary.TLS = "h2"
	binary.H2BinaryModes = []string{"h2.pseudo-crlf"}
	binary.H2BinaryPseudoTarget = "authority"
	binary.H2BinaryTag = "isolated"
	binary.Authority = "lab.test"
	binary.DeclaredLength = 4
	binary.SmuggledBody = "GET /admin HTTP/1.1\r\nHost: lab.test\r\n\r\n"
	binary.SuccessContains = "admin"
	binary.Attempts = 2
	binary.OOB = true

	cases := []struct {
		job  JobConfig
		want string
	}{
		{wcd, "wcd-path-delimiter"},
		{schema, "error-schema-miner"},
		{idor, "idor-entropy-diff"},
		{binary, "h2-binary-smuggle"},
	}
	for _, tc := range cases {
		p, err := buildProbe(&tc.job)
		if err != nil {
			t.Fatal(err)
		}
		if p.Name() != tc.want {
			t.Fatalf("probe name = %q, want %q", p.Name(), tc.want)
		}
	}

	gotWCD, _ := buildProbe(&wcd)
	wcdProbe := gotWCD.(*probe.WCDPathDelimiterProbe)
	if len(wcdProbe.Delimiters) != 1 || wcdProbe.Delimiters[0] != ".css" ||
		wcdProbe.Verify != &verify || wcdProbe.Threshold != 0.03 ||
		wcdProbe.MaxRequests != 9 || !wcdProbe.OOB {
		t.Fatalf("wcd options = %+v", wcdProbe)
	}

	gotSchema, _ := buildProbe(&schema)
	schemaProbe := gotSchema.(*probe.SchemaMinerProbe)
	if schemaProbe.Method != "POST" || len(schemaProbe.Seeds) != 1 ||
		schemaProbe.MaxFields != 3 || schemaProbe.MaxRequests != 6 || !schemaProbe.OOB {
		t.Fatalf("schema options = %+v", schemaProbe)
	}

	gotIDOR, _ := buildProbe(&idor)
	idorProbe := gotIDOR.(*probe.IDOREntropyProbe)
	if idorProbe.ObjectID != "42" || len(idorProbe.MassFields) != 1 ||
		!idorProbe.AllowWrite || idorProbe.MaxPairs != 2 ||
		idorProbe.Threshold != 0.05 || !idorProbe.OOB {
		t.Fatalf("idor options = %+v", idorProbe)
	}

	gotBinary, _ := buildProbe(&binary)
	binaryProbe := gotBinary.(*probe.H2BinarySmuggleProbe)
	if len(binaryProbe.Modes) != 1 || binaryProbe.Modes[0] != "h2.pseudo-crlf" ||
		binaryProbe.PseudoTarget != "authority" || binaryProbe.Tag != "isolated" ||
		binaryProbe.Authority != "lab.test" || binaryProbe.DeclaredLength != 4 ||
		binaryProbe.SuccessContains != "admin" || binaryProbe.Attempts != 2 || !binaryProbe.OOB {
		t.Fatalf("binary options = %+v", binaryProbe)
	}
}
