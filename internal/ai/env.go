package ai

// FromEnv picks the AI provider configured through environment variables, or
// nil when none is set (callers then fall back to the offline MockProvider).
// OmniRoute is preferred when its URL is set, then Gemini, then Anthropic. The result is
// wrapped in a response cache.
//
//	KONSOLGW_OMNIROUTE_URL / KONSOLGW_OMNIROUTE_API_KEY / KONSOLGW_OMNIROUTE_MODEL
//	KONSOLGW_GEMINI_API_KEY / KONSOLGW_GEMINI_MODEL
//	KONSOLGW_ANTHROPIC_API_KEY / KONSOLGW_ANTHROPIC_MODEL
func FromEnv(getenv func(string) string) Provider {
	if u := getenv("KONSOLGW_OMNIROUTE_URL"); u != "" {
		return &CachedProvider{Inner: &OmniRouteProvider{BaseURL: u, APIKey: getenv("KONSOLGW_OMNIROUTE_API_KEY"), Model: getenv("KONSOLGW_OMNIROUTE_MODEL")}}
	}
	if key := getenv("KONSOLGW_GEMINI_API_KEY"); key != "" {
		return &CachedProvider{Inner: &GeminiProvider{APIKey: key, Model: getenv("KONSOLGW_GEMINI_MODEL")}}
	}
	if key := getenv("KONSOLGW_ANTHROPIC_API_KEY"); key != "" {
		return &CachedProvider{Inner: &AnthropicProvider{APIKey: key, Model: getenv("KONSOLGW_ANTHROPIC_MODEL")}}
	}
	return nil
}
