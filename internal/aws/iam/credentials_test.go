package iam_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/nrndev/pogi/internal/awstest"
)

// totp is the RFC 6238 code of a step, as an authenticator app makes it.
func totp(t *testing.T, seed string, step int64) string {
	t.Helper()
	key, err := base32.StdEncoding.DecodeString(seed)
	if err != nil {
		t.Fatal(err)
	}
	h := hmac.New(sha1.New, key)
	_ = binary.Write(h, binary.BigEndian, step)
	sum := h.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

func TestVirtualMFADevice(t *testing.T) {
	ctx := context.Background()
	_, endpoint := serve(t)
	c := iam.NewFromConfig(awstest.Config(t, endpoint))
	if _, err := c.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("ann")}); err != nil {
		t.Fatal(err)
	}
	dev, err := c.CreateVirtualMFADevice(ctx, &iam.CreateVirtualMFADeviceInput{VirtualMFADeviceName: aws.String("phone")})
	if err != nil {
		t.Fatal(err)
	}
	serial, seed := *dev.VirtualMFADevice.SerialNumber, string(dev.VirtualMFADevice.Base32StringSeed)
	if serial != "arn:aws:iam::000000000000:mfa/phone" || len(dev.VirtualMFADevice.QRCodePNG) < 8 {
		t.Fatalf("device = %+v", dev.VirtualMFADevice)
	}
	if _, err := c.CreateVirtualMFADevice(ctx, &iam.CreateVirtualMFADeviceInput{VirtualMFADeviceName: aws.String("phone")}); !is[*types.EntityAlreadyExistsException](err) {
		t.Fatalf("duplicate device err = %v", err)
	}
	enable := func(user string, a, b string) error {
		_, err := c.EnableMFADevice(ctx, &iam.EnableMFADeviceInput{UserName: aws.String(user), SerialNumber: aws.String(serial), AuthenticationCode1: aws.String(a), AuthenticationCode2: aws.String(b)})
		return err
	}
	if err := enable("ann", "000000", "111111"); err == nil || !errHas(err, "Authentication code for device is not valid.") {
		t.Fatalf("wrong codes err = %v", err)
	}
	step := time.Now().Unix() / 30
	if err := enable("ann", totp(t, seed, step), totp(t, seed, step+1)); err != nil {
		t.Fatal(err)
	}
	if err := enable("ann", totp(t, seed, step+1), totp(t, seed, step+2)); !is[*types.EntityAlreadyExistsException](err) {
		t.Fatalf("second enable err = %v", err)
	}
	devs, _ := c.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: aws.String("ann")})
	if len(devs.MFADevices) != 1 || *devs.MFADevices[0].SerialNumber != serial {
		t.Fatalf("devices = %+v", devs.MFADevices)
	}
	if _, err := c.DeleteVirtualMFADevice(ctx, &iam.DeleteVirtualMFADeviceInput{SerialNumber: aws.String(serial)}); !is[*types.DeleteConflictException](err) {
		t.Fatalf("delete while enabled err = %v", err)
	}
	if _, err := c.DeleteUser(ctx, &iam.DeleteUserInput{UserName: aws.String("ann")}); !is[*types.DeleteConflictException](err) {
		t.Fatalf("delete user with a device err = %v", err)
	}
	// A code is good once: the same pair does not resync the device.
	if _, err := c.ResyncMFADevice(ctx, &iam.ResyncMFADeviceInput{UserName: aws.String("ann"), SerialNumber: aws.String(serial),
		AuthenticationCode1: aws.String(totp(t, seed, step)), AuthenticationCode2: aws.String(totp(t, seed, step+1))}); err == nil {
		t.Fatal("a used code pair resynced the device")
	}
	if _, err := c.DeactivateMFADevice(ctx, &iam.DeactivateMFADeviceInput{UserName: aws.String("ann"), SerialNumber: aws.String(serial)}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeleteVirtualMFADevice(ctx, &iam.DeleteVirtualMFADeviceInput{SerialNumber: aws.String(serial)}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeleteVirtualMFADevice(ctx, &iam.DeleteVirtualMFADeviceInput{SerialNumber: aws.String(serial)}); !is[*types.NoSuchEntityException](err) {
		t.Fatalf("second delete err = %v", err)
	}
}

func errHas(err error, s string) bool { return err != nil && contains(err.Error(), s) }

func contains(a, b string) bool {
	for i := 0; i+len(b) <= len(a); i++ {
		if a[i:i+len(b)] == b {
			return true
		}
	}
	return false
}

func TestPasswordPolicyRules(t *testing.T) {
	ctx := context.Background()
	_, endpoint := serve(t)
	c := iam.NewFromConfig(awstest.Config(t, endpoint))
	if _, err := c.UpdateAccountPasswordPolicy(ctx, &iam.UpdateAccountPasswordPolicyInput{MinimumPasswordLength: aws.Int32(12), RequireSymbols: true, PasswordReusePrevention: aws.Int32(2)}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateAccountPasswordPolicy(ctx, &iam.UpdateAccountPasswordPolicyInput{MinimumPasswordLength: aws.Int32(5)}); err == nil {
		t.Fatal("a minimum length of 5 was accepted")
	}
	c.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("bob")})
	if _, err := c.CreateLoginProfile(ctx, &iam.CreateLoginProfileInput{UserName: aws.String("bob"), Password: aws.String("short!")}); !errHas(err, "minimum length of 12") {
		t.Fatalf("short password err = %v", err)
	}
	if _, err := c.CreateLoginProfile(ctx, &iam.CreateLoginProfileInput{UserName: aws.String("bob"), Password: aws.String("longenoughbutnosymbol")}); !errHas(err, "at least one symbol") {
		t.Fatalf("no symbol err = %v", err)
	}
	if _, err := c.CreateLoginProfile(ctx, &iam.CreateLoginProfileInput{UserName: aws.String("bob"), Password: aws.String("long-enough-password!")}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateLoginProfile(ctx, &iam.UpdateLoginProfileInput{UserName: aws.String("bob"), Password: aws.String("long-enough-password!")}); !errHas(err, "same as previously used") {
		t.Fatalf("reuse err = %v", err)
	}
}
