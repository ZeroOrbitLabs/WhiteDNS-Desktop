package engineconfig

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"whitedns-desktop/internal/model"
)

// Soar is a separate protocol. MasterDNS encryption and MTU knobs are never
// translated into Soar options; only the common local proxy settings are used.
func renderSoarConfig(connection model.ConnectionProfile, runtime model.SettingsProfile) (string, error) {
	if err := model.ValidateSoarProfile(connection); err != nil {
		return "", err
	}
	options := model.DefaultSoarSettings()
	if connection.SoarSettings != nil {
		options = *connection.SoarSettings
	}
	host := runtime.ListenIP
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("the internal Soar listener must use a loopback address")
	}
	cfg := struct {
		Zone            string             `json:"zone"`
		Key             string             `json:"server_public_key"`
		Listen          string             `json:"listen"`
		Username        string             `json:"username"`
		Password        string             `json:"password"`
		SystemResolvers []string           `json:"system_resolvers,omitempty"`
		Soar            model.SoarSettings `json:"soar"`
	}{connection.Domain, connection.EncryptionKey, net.JoinHostPort(host, strconv.Itoa(runtime.ListenPort)), runtime.SOCKSUsername, runtime.SOCKSPassword, systemResolvers(), options}
	if !runtime.SOCKS5Authentication {
		cfg.Username = ""
		cfg.Password = ""
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	return string(raw), err
}

// systemResolvers reads the OS DNS servers (resolv.conf) so Soar discovery
// can start from the network's own resolvers; capped at eight by the engine.
func systemResolvers() []string {
	file, err := os.Open("/run/systemd/resolve/resolv.conf")
	if err != nil {
		file, err = os.Open("/etc/resolv.conf")
	}
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() && len(out) < 8 {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if ip := net.ParseIP(fields[1]); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() {
				out = append(out, fields[1])
			}
		}
	}
	return out
}
