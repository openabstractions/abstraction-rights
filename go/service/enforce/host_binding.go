package enforce

import "context"

type expectedHostBindingKey struct{}

type expectedHostBinding struct {
	host    string
	binding string
}

// WithExpectedHostBinding records the registration (router Host.BindingID)
// that the caller selected for host. A decision on host:<host> made with ctx
// matches a bound permit only when the permit, this value and the current
// registration all name the same binding.
func WithExpectedHostBinding(ctx context.Context, host, binding string) context.Context {
	return context.WithValue(ctx, expectedHostBindingKey{}, expectedHostBinding{host: host, binding: binding})
}

// ExpectedHostBinding reads the value WithExpectedHostBinding set for host.
func ExpectedHostBinding(ctx context.Context, host string) (binding string, ok bool) {
	expected, ok := ctx.Value(expectedHostBindingKey{}).(expectedHostBinding)
	if !ok || expected.host != host {
		return "", false
	}
	return expected.binding, true
}
