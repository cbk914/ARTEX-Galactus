//go:build !linux

package networkgateway

import (
	"context"
	"errors"
)

func ServeUnix(context.Context, string, *Gateway) error {
	return errors.New("campaign gateway Unix socket requires Linux")
}
