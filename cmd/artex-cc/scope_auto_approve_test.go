package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type fakeAutoApproveStore struct {
	engagements map[int64]bool
	err         error
	set         []int64
}

func (f *fakeAutoApproveStore) GetEngagement(_ context.Context, id int64) (*tools.EngagementDetail, error) {
	if f.err != nil || !f.engagements[id] {
		return nil, f.err
	}
	return &tools.EngagementDetail{EngagementSummary: tools.EngagementSummary{ID: id}}, nil
}

func (f *fakeAutoApproveStore) SetAgentScopeAutoApprove(id int64) { f.set = append(f.set, id) }

func TestApplyAgentScopeAutoApprove(t *testing.T) {
	for _, tt := range []struct {
		name    string
		on      bool
		taskID  int64
		err     error
		want    []int64
		wantErr bool
	}{
		{name: "off", taskID: 7},
		{name: "on", on: true, taskID: 7, want: []int64{7}},
		{name: "no engagement in .artex.json", on: true},
		{name: "engagement no longer exists", on: true, taskID: 8},
		{name: "lookup fails", on: true, taskID: 7, err: errors.New("database unavailable"), wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAutoApproveStore{engagements: map[int64]bool{7: true}, err: tt.err}
			err := applyAgentScopeAutoApprove(context.Background(), f, tt.on, tt.taskID)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error %v", err, tt.wantErr)
			}
			if len(f.set) != len(tt.want) || (len(tt.want) > 0 && f.set[0] != tt.want[0]) {
				t.Errorf("opted in %v, want %v", f.set, tt.want)
			}
		})
	}
}

func TestAgentScopeAutoApproveSetting(t *testing.T) {
	for _, tt := range []struct {
		name       string
		engagement bool
		env        string
		want       bool
		wantErr    bool
	}{
		{name: "default off"},
		{name: "engagement", engagement: true, want: true},
		{name: "env on", env: " true ", want: true},
		{name: "env off overrides engagement", engagement: true, env: "0"},
		{name: "env typo", env: "yes", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := agentScopeAutoApprove(tt.engagement, tt.env)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "not a boolean") {
					t.Fatalf("err = %v, want a not a boolean error", err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("= %v, %v, want %v", got, err, tt.want)
			}
		})
	}
}
