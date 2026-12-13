-- Native Gemini protocol profiles: widen the llm_profiles.format CHECK to
-- admit 'gemini' (native Google generateContent REST API, implemented by
-- the agent package's geminiProvider).
-- The constraint is named in the baseline schema (llm_profiles_format_check);
-- recreate it with the additional value.

ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai', 'anthropic', 'openai-responses', 'gemini'));
