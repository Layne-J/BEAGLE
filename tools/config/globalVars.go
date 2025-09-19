package config

// TODO: The threatPorts list below is hardcoded due to issues with dashboard.yaml resetting on relaunch.
// Future maintenance: Refactor to always use the YAML config once the reset bug is fixed.
// (See conversation 2025-08-29 for details.)
var ThreatPorts = map[int]bool{
	21:   true, //FTP
	22:   true, //SSH
	23:   true, //Telnet
	25:   true, //SMTP
	137:  true, //NetBIOS Name Service
	139:  true, //NetBIOS Session Service
	445:  true, //SMB
	1433: true, //MSSQL
	3389: true, //RDP
	5900: true, //VNC
}
