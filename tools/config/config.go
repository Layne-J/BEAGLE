package config

import (
	"fmt"
	"os"
	"sync"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"
)

type DashboardConfig struct {
	Ignored     map[string]bool `yaml:"ignored"`
	Focused     string          `yaml:"focused"`
	Expanded    bool            `yaml:"expanded"`
	ThreatPorts []int           `yaml:"threat_ports"`
}

var (
	currentCfg *DashboardConfig
	cfgPath    string
	mu         sync.RWMutex
)

// Load initial config
func LoadConfig(path string) (*DashboardConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg DashboardConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	// Ensure Ignored is initialized
	if cfg.Ignored == nil {
		cfg.Ignored = make(map[string]bool)
	}

	mu.Lock()
	currentCfg = &cfg
	cfgPath = path
	mu.Unlock()

	fmt.Printf("Loaded config: %+v\n", cfg)

	return &cfg, nil
}

// Save config safely
func SaveConfig(cfg *DashboardConfig) error {
	mu.Lock()
	defer mu.Unlock()
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(cfgPath, data, 0600)
}

// Get current config safely
func Current() *DashboardConfig {
	mu.RLock()
	defer mu.RUnlock()
	return currentCfg
}

// Start watching the config file for changes
func WatchConfig(onReload func(*DashboardConfig)) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}

	go func() {
		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				if event.Op&(fsnotify.Write|fsnotify.Create) != 0 {
					// File updated → reload
					if cfg, err := LoadConfig(cfgPath); err == nil {
						fmt.Println("🔄 Config reloaded from YAML")
						onReload(cfg) // callback into your dashboard/state
					} else {
						fmt.Println("⚠️ Error reloading config:", err)
					}
				}
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				fmt.Println("Watcher error:", err)
			}
		}
	}()

	return watcher.Add(cfgPath)
}
