// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

package ruletable

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	effectv1 "github.com/cerbos/cerbos/api/genpb/cerbos/effect/v1"
	enginev1 "github.com/cerbos/cerbos/api/genpb/cerbos/engine/v1"
	"github.com/cerbos/cerbos/internal/compile"
	"github.com/cerbos/cerbos/internal/evaluator"
	"github.com/cerbos/cerbos/internal/schema"
	"github.com/cerbos/cerbos/internal/storage/disk"
)

// TestPlanStrictOtherRoleDeny covers a resource that lacks an attribute read by one role's DENY condition while
// another role's ALLOW is satisfied. With strict evaluation Check denies, so the residual must not allow.
func TestPlanStrictOtherRoleDeny(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "doc.yaml"), []byte(`apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: default
  resource: doc
  rules:
    - actions: [read]
      effect: EFFECT_DENY
      roles: [role_a]
      condition:
        match:
          expr: R.attr.archived
    - actions: [read]
      effect: EFFECT_ALLOW
      roles: [role_b]
      condition:
        match:
          expr: R.attr.public
`), 0o600))

	ctx := t.Context()
	store, err := disk.NewStore(ctx, &disk.Conf{Directory: dir})
	require.NoError(t, err)
	protoRT := NewProtoRuletable()
	require.NoError(t, LoadPolicies(ctx, protoRT, compile.NewManager(store)))
	rt, err := NewRuleTable(protoRT)
	require.NoError(t, err)
	schemaMgr, err := schema.NewStaticFromConf(schema.NewConf(schema.EnforcementNone), rt.Schemas, rt.JsonSchemas)
	require.NoError(t, err)

	now := time.Now()
	nowFn := func() time.Time { return now }
	principal := &enginev1.Principal{Id: "u1", Roles: []string{"role_a", "role_b"}}

	for _, tc := range []struct {
		action       string
		wantEffect   effectv1.Effect
		strict       bool
		wantResidual bool
		wantResErr   bool
	}{
		{action: "read", strict: false, wantEffect: effectv1.Effect_EFFECT_ALLOW, wantResidual: true},
		{action: "read", strict: true, wantEffect: effectv1.Effect_EFFECT_DENY, wantResErr: true},
	} {
		input := &enginev1.CheckInput{
			RequestId: "test",
			Actions:   []string{tc.action},
			Principal: principal,
			Resource:  &enginev1.Resource{Kind: "doc", Id: "d1", Attr: map[string]*structpb.Value{"public": structpb.NewBoolValue(true)}},
		}
		conf := &evaluator.Conf{}
		conf.SetDefaults()
		conf.StrictEvaluation = tc.strict
		opts := []evaluator.CheckOpt{evaluator.WithNowFunc(nowFn)}

		outputs, _, err := rt.Check(ctx, conf, schemaMgr, []*enginev1.CheckInput{input}, opts...)
		require.NoError(t, err)
		require.Equal(t, tc.wantEffect, outputs[0].Actions[tc.action].GetEffect(), "action=%s strict=%t", tc.action, tc.strict)

		evalParams := evaluator.NewCheckOptions(ctx, conf, opts...).EvalParams
		planInput := &enginev1.PlanResourcesInput{RequestId: "test", Principal: principal, Resource: &enginev1.PlanResourcesInput_Resource{Kind: "doc"}, Actions: []string{tc.action}}
		p, _, err := rt.newPlanRequest(ctx, schemaMgr, planInput, evalParams)
		require.NoError(t, err)
		ap, err := rt.planAction(ctx, p, tc.action)
		require.NoError(t, err)

		have, err := evalResidual(ctx, ap.ast, input, conf.Globals, nowFn)
		if tc.wantResErr {
			require.Error(t, err, "action=%s strict=%t residual=%s", tc.action, tc.strict, astString(ap.ast))
			continue
		}
		require.NoError(t, err)
		require.Equal(t, tc.wantResidual, have, "action=%s strict=%t residual=%s", tc.action, tc.strict, astString(ap.ast))
	}
}
