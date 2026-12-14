/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package onepasswordsdk

import (
	"context"
	"testing"

	"github.com/1password/onepassword-sdk-go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
)

// A rotated token in the referenced Secret must reach the client, even though
// the store object itself is unchanged.
func TestNewClientFollowsRotatedToken(t *testing.T) {
	built := 0
	orig := newSDKClient
	newSDKClient = func(_ context.Context, _ ...onepassword.ClientOption) (*onepassword.Client, error) {
		built++
		return &onepassword.Client{}, nil
	}
	t.Cleanup(func() { newSDKClient = orig })

	ns := "external-secrets"
	store := &esv1.ClusterSecretStore{
		Kind: esv1.ClusterSecretStoreKind,
		Name: "onepassword", ResourceVersion: "1722",
		Spec: esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{OnePasswordSDK: &esv1.OnePasswordSDKProvider{
			Environment: "env-id",
			Auth: &esv1.OnePasswordSDKAuth{ServiceAccountSecretRef: esmeta.SecretKeySelector{
				Name: "onepassword-service-account-token", Namespace: &ns, Key: "token",
			}},
		}}},
	}
	secret := &corev1.Secret{
		Name: "onepassword-service-account-token", Namespace: ns,
		Data: map[string][]byte{"token": []byte("old-token")},
	}
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).Build()
	p := NewProvider().(*Provider)
	ctx := context.Background()

	first, err := p.NewClient(ctx, store, kube, ns)
	if err != nil {
		t.Fatal(err)
	}
	again, err := p.NewClient(ctx, store, kube, ns)
	if err != nil {
		t.Fatal(err)
	}
	if again != first || built != 1 {
		t.Fatalf("same token: want the cached client, built %d clients", built)
	}

	secret.Data["token"] = []byte("new-token")
	if err := kube.Update(ctx, secret); err != nil {
		t.Fatal(err)
	}
	rotated, err := p.NewClient(ctx, store, kube, ns)
	if err != nil {
		t.Fatal(err)
	}
	if rotated == first || built != 2 {
		t.Fatalf("rotated token: want a new client, built %d clients", built)
	}
	again, err = p.NewClient(ctx, store, kube, ns)
	if err != nil {
		t.Fatal(err)
	}
	if again != rotated || built != 2 {
		t.Fatalf("after rotation: want the new client cached, built %d clients", built)
	}
}

func TestClientVersion(t *testing.T) {
	if clientVersion("1", "a") == clientVersion("1", "b") {
		t.Fatal("a different token must give a different version")
	}
	if clientVersion("1", "a") == clientVersion("2", "a") {
		t.Fatal("a different store version must give a different version")
	}
	if v := clientVersion("1", "secret-token"); len(v) != len("1/")+16 {
		t.Fatalf("unexpected version %q: must not carry the token itself", v)
	}
}
