package settingsstore

// Names shared by the dashboard, the CLI and serve (CONTRACT, frozen by the main thread).

// Audit actions. Detail lists the changed key paths, never a value.
const (
	AuditSave    = "settings_save"    // a dashboard save or `mooring settings set|unset|import`
	AuditRestore = "settings_restore" // a restore of an older version
	AuditReset   = "settings_reset"   // `mooring settings reset`
	AuditAdopt   = "settings_adopt"   // `mooring settings adopt`
	AuditRestart = "settings_restart" // the dashboard's Restart Mooring button
)

// Alert kinds (alert.Outbox.Kind, raised with alertstore.EnqueueInfra).
const (
	// AlertChanged (WARNING): a change of a security-tier key, from the dashboard or the CLI.
	AlertChanged = "settings_changed"
	// AlertTampered (CRITICAL): the newest stored settings fail their integrity check; the service
	// runs on config.yaml and the defaults alone. Resolved when a valid version is in force again.
	AlertTampered = "settings_tampered"
)

// ExitRestart is the exit status of `mooring serve` after the dashboard's Restart Mooring button:
// the unit restarts on it (RestartForceExitStatus) and counts it as a clean exit (SuccessExitStatus).
const ExitRestart = 75
