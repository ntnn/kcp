/*
Copyright 2026 The kcp Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package holders

import (
	"testing"

	"github.com/stretchr/testify/assert"

	corev1 "k8s.io/api/core/v1"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
)

// recorded is a recorder that keeps what it is given.
type recorded struct {
	statements, transitions, certifications, recoveries map[string]int
	invalid                                             map[string]int
	unverified                                          map[string]int
}

func newRecorded() *recorded {
	return &recorded{
		statements:     map[string]int{},
		transitions:    map[string]int{},
		certifications: map[string]int{},
		recoveries:     map[string]int{},
		invalid:        map[string]int{},
		unverified:     map[string]int{},
	}
}

func (r *recorded) statementStored(identityHash string) { r.statements[identityHash]++ }
func (r *recorded) transitionsStored(identityHash string, transitions int) {
	r.transitions[identityHash] += transitions
}
func (r *recorded) certificationStored(identityHash string) { r.certifications[identityHash]++ }
func (r *recorded) recoveryStored(identityHash string)      { r.recoveries[identityHash]++ }
func (r *recorded) invalidHolders(resource, reason string, delta int) {
	r.invalid[resource+"/"+reason] += delta
}
func (r *recorded) unverifiedAnchorHolders(resource string, delta int) {
	r.unverified[resource] += delta
}

func holderWith(hash string, status *identityv1alpha1.HolderStatus, conds ...conditionsv1alpha1.Condition) APIExport {
	export := exportWithHash("cluster", "export", hash)
	export.Status.Identity = status
	export.Status.Conditions = conds
	return APIExport{APIExport: export}
}

func TestRecordStored(t *testing.T) {
	t.Parallel()

	statement := func(signature string) *identityv1alpha1.Statement {
		return &identityv1alpha1.Statement{Signature: []byte(signature)}
	}

	cases := map[string]struct {
		before, after *identityv1alpha1.HolderStatus
		afterHash     string

		statements, transitions, certifications, recoveries int
	}{
		"nothing published": {},
		"first status without anything signed": {
			after: &identityv1alpha1.HolderStatus{Anchor: []byte("anchor")},
		},
		"first statement": {
			before:     &identityv1alpha1.HolderStatus{},
			after:      &identityv1alpha1.HolderStatus{Current: statement("one")},
			statements: 1,
		},
		"same statement written again": {
			before: &identityv1alpha1.HolderStatus{Current: statement("one")},
			after:  &identityv1alpha1.HolderStatus{Current: statement("one"), MembersDigest: "changed"},
		},
		"next statement": {
			before:     &identityv1alpha1.HolderStatus{Current: statement("one")},
			after:      &identityv1alpha1.HolderStatus{Current: statement("two")},
			statements: 1,
		},
		"statement removed by a conflict": {
			before: &identityv1alpha1.HolderStatus{Current: statement("one")},
			after:  &identityv1alpha1.HolderStatus{Evidence: []identityv1alpha1.Statement{*statement("one"), *statement("other")}},
		},
		"transition, which is the current statement too": {
			before:      &identityv1alpha1.HolderStatus{Current: statement("one")},
			after:       &identityv1alpha1.HolderStatus{Current: statement("two"), Chain: []identityv1alpha1.Statement{*statement("two")}},
			statements:  1,
			transitions: 1,
		},
		"two transitions at once": {
			before:      &identityv1alpha1.HolderStatus{},
			after:       &identityv1alpha1.HolderStatus{Chain: []identityv1alpha1.Statement{*statement("one"), *statement("two")}},
			transitions: 2,
		},
		"chain dropped by a recovery": {
			before:     &identityv1alpha1.HolderStatus{Chain: []identityv1alpha1.Statement{*statement("one")}},
			after:      &identityv1alpha1.HolderStatus{Recovery: &identityv1alpha1.Recovery{Signature: []byte("recovery")}},
			recoveries: 1,
		},
		"newer recovery": {
			before:     &identityv1alpha1.HolderStatus{Recovery: &identityv1alpha1.Recovery{Signature: []byte("first")}},
			after:      &identityv1alpha1.HolderStatus{Recovery: &identityv1alpha1.Recovery{Signature: []byte("second")}},
			recoveries: 1,
		},
		"certification": {
			before:         &identityv1alpha1.HolderStatus{},
			after:          &identityv1alpha1.HolderStatus{Certification: &identityv1alpha1.Certification{Signature: []byte("certified")}},
			certifications: 1,
		},
		"certification kept": {
			before: &identityv1alpha1.HolderStatus{Certification: &identityv1alpha1.Certification{Signature: []byte("certified")}},
			after:  &identityv1alpha1.HolderStatus{Certification: &identityv1alpha1.Certification{Signature: []byte("certified")}},
		},
		"holder moved to another identity": {
			before:     &identityv1alpha1.HolderStatus{Current: statement("one")},
			after:      &identityv1alpha1.HolderStatus{Current: statement("one")},
			afterHash:  "other",
			statements: 1,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			afterHash := cas.afterHash
			if afterHash == "" {
				afterHash = "hash"
			}
			record := newRecorded()
			recordStored(record, holderWith("hash", cas.before), holderWith(afterHash, cas.after))

			assert.Equal(t, cas.statements, record.statements[afterHash], "statements")
			assert.Equal(t, cas.transitions, record.transitions[afterHash], "transitions")
			assert.Equal(t, cas.certifications, record.certifications[afterHash], "certifications")
			assert.Equal(t, cas.recoveries, record.recoveries[afterHash], "recoveries")
		})
	}
}

func TestRecordState(t *testing.T) {
	t.Parallel()

	valid := conditionsv1alpha1.Condition{Type: identityv1alpha1.IdentityValid, Status: corev1.ConditionTrue}
	conflict := conditionsv1alpha1.Condition{Type: identityv1alpha1.IdentityValid, Status: corev1.ConditionFalse, Reason: identityv1alpha1.IdentityStatementConflictReason}
	notMember := conditionsv1alpha1.Condition{Type: identityv1alpha1.IdentityValid, Status: corev1.ConditionFalse, Reason: identityv1alpha1.IdentityNotMemberReason}
	unverified := conditionsv1alpha1.Condition{Type: identityv1alpha1.IdentityAnchorVerified, Status: corev1.ConditionFalse}
	verified := conditionsv1alpha1.Condition{Type: identityv1alpha1.IdentityAnchorVerified, Status: corev1.ConditionTrue}

	record := newRecorded()
	// What an informer reports for three holders over time.
	recordState(record, "apiexports", holderWith("a", nil, valid, unverified), 1)
	recordState(record, "apiexports", holderWith("b", nil, conflict, verified), 1)
	recordState(record, "apiexports", holderWith("c", nil), 1)
	assert.Equal(t, map[string]int{"apiexports/" + identityv1alpha1.IdentityStatementConflictReason: 1}, record.invalid)
	assert.Equal(t, map[string]int{"apiexports": 1}, record.unverified)

	// b is repaired, a is certified, c turns out to be no member.
	recordState(record, "apiexports", holderWith("b", nil, conflict, verified), -1)
	recordState(record, "apiexports", holderWith("b", nil, valid, verified), 1)
	recordState(record, "apiexports", holderWith("a", nil, valid, unverified), -1)
	recordState(record, "apiexports", holderWith("a", nil, valid, verified), 1)
	recordState(record, "apiexports", holderWith("c", nil), -1)
	recordState(record, "apiexports", holderWith("c", nil, notMember), 1)
	assert.Equal(t, map[string]int{
		"apiexports/" + identityv1alpha1.IdentityStatementConflictReason: 0,
		"apiexports/" + identityv1alpha1.IdentityNotMemberReason:         1,
	}, record.invalid)
	assert.Equal(t, map[string]int{"apiexports": 0}, record.unverified)

	// c is deleted.
	recordState(record, "apiexports", holderWith("c", nil, notMember), -1)
	assert.Equal(t, 0, record.invalid["apiexports/"+identityv1alpha1.IdentityNotMemberReason])
}
