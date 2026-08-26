package auditlog

import "regexp"

const redactionMarker = "[REDACTED]"

var sensitivePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(\b[A-Z_][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*=)([^\s]+)`),
	regexp.MustCompile(`(?i)(authorization\s*:\s*(?:bearer|basic)?\s*)([^\s'\"]+)`),
	regexp.MustCompile(`(?i)(--(?:token|password|passwd|secret|api-key|access-key|client-secret|credential)(?:=|\s+))(?:'[^']*'|"[^"]*"|[^\s'\"]+)`),
	regexp.MustCompile(`(?i)([?&](?:token|access_token|api_key|apikey|key|password|passwd|secret|client_secret|credential|authorization|signature|sig|x-amz-signature)=)([^&#\s'\"]+)`),
}

// redactSensitive replaces recognized credential values and preserves labels.
// It returns changed=false when no recognized secret form exists.
func redactSensitive(value string) (string, bool) {
	redacted := value
	changed := false
	for _, pattern := range sensitivePatterns {
		next := pattern.ReplaceAllString(redacted, `${1}`+redactionMarker)
		if next != redacted {
			changed = true
			redacted = next
		}
	}
	return redacted, changed
}
