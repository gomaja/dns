package dns

// Plan 9 reports transient failures through the error's Temporary method.
func retryableSocketError(error) bool { return false }
