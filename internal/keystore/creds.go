package keystore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Creds encrypts and decrypts systemd credentials. Tests use a fake.
type Creds interface {
	Encrypt(name string, plain []byte, out string) error
	Decrypt(name, in string) ([]byte, error)
	Reload() error
}

// MinSystemd is the first systemd whose systemd-creds and
// LoadCredentialEncrypted= behave as this package expects.
const MinSystemd = 250

// Systemd runs the real systemd-creds and systemctl.
type Systemd struct{}

// Encrypt runs: systemd-creds encrypt --name=NAME --with-key=auto - OUT.
// "auto" seals to the TPM2 chip and the host key when the machine has a TPM2,
// and to the host key alone when it has none or runs in a container
// (systemd-creds(1), systemd 255). The host key is
// /var/lib/systemd/credential.secret, readable by root only.
func (Systemd) Encrypt(name string, plain []byte, out string) error {
	cmd := exec.Command("systemd-creds", "encrypt", "--name="+name, "--with-key=auto", "-", out)
	cmd.Stdin = bytes.NewReader(plain)
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemd-creds encrypt: %v: %s", err, strings.TrimSpace(string(b)))
	}
	return nil
}

// Decrypt runs: systemd-creds decrypt --name=NAME IN -.
// The host key is readable by root only, so anyone else gets ErrNeedRoot.
func (Systemd) Decrypt(name, in string) ([]byte, error) {
	if os.Geteuid() != 0 {
		return nil, ErrNeedRoot
	}
	var out, errb bytes.Buffer
	cmd := exec.Command("systemd-creds", "decrypt", "--name="+name, in, "-")
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("systemd-creds decrypt: %v: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// Reload runs systemctl daemon-reload.
func (Systemd) Reload() error {
	if b, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %v: %s", err, strings.TrimSpace(string(b)))
	}
	return nil
}

// DetectSystemd returns the real Creds when this machine runs systemd
// MinSystemd or later, or nil and the reason it can't be used.
func DetectSystemd() (Creds, string) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return nil, "this machine is not running systemd"
	}
	b, err := exec.Command("systemd-creds", "--version").Output()
	if err != nil {
		return nil, "systemd-creds is not installed"
	}
	v, err := systemdVersion(string(b))
	if err != nil {
		return nil, err.Error()
	}
	if v < MinSystemd {
		return nil, fmt.Sprintf("systemd %d is older than %d", v, MinSystemd)
	}
	return Systemd{}, ""
}

// systemdVersion reads "systemd 255 (255.4-1ubuntu8)" from --version.
func systemdVersion(out string) (int, error) {
	f := strings.Fields(out)
	if len(f) < 2 || f[0] != "systemd" {
		return 0, errors.New("can't read the systemd version")
	}
	return strconv.Atoi(f[1])
}
