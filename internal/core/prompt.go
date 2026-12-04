package core

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// AgentPromptResult is returned by RenderAgentPrompt for GET /agent/v1/prompt.
type AgentPromptResult struct {
	Prompt            string `json:"prompt"`
	SchemaVersion     int    `json:"schemaVersion"`
	SchemaFingerprint string `json:"schemaFingerprint"`
}

// RenderLLMsTxt renders a compact, token-efficient public Markdown discovery summary
// for GET /llms.txt. It strictly omits secrets, API keys, internal IDs, and private users.
func (e *Engine) RenderLLMsTxt(ctx context.Context, siteSlug string) (string, error) {
	return e.RenderLLMsTxtForKey(ctx, siteSlug, nil)
}

// RenderLLMsTxtForKey renders GET /llms.txt, strictly filtering post types by key.AllowedPostTypes
// when a scoped API key is provided.
func (e *Engine) RenderLLMsTxtForKey(ctx context.Context, siteSlug string, key *domain.APIKey) (string, error) {
	contract, err := e.GetSiteSchema(ctx, siteSlug)
	if err != nil {
		return "", err
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return "", err
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s\n\n", contract.Site.Name)
	if summary := strings.TrimSpace(site.Visibility.AEO.Summary); summary != "" {
		fmt.Fprintf(&sb, "> %s\n\n", strings.ReplaceAll(summary, "\n", "\n> "))
	} else {
		fmt.Fprintf(&sb, "> OvertCMS Core Agentic Headless CMS\n\n")
	}
	fmt.Fprintf(&sb, "- **Site:** `%s`\n", contract.Site.Slug)
	if contract.Site.BaseURL != "" {
		fmt.Fprintf(&sb, "- **Base URL:** %s\n", contract.Site.BaseURL)
	}
	fmt.Fprintf(&sb, "- **Default Locale:** `%s` (locales: %s)\n", contract.Site.DefaultLocale, strings.Join(contract.Site.Locales, ", "))
	fmt.Fprintf(&sb, "- **Schema Version:** %d\n", contract.SchemaVersion)
	fmt.Fprintf(&sb, "- **Schema Fingerprint:** `%s`\n", contract.SchemaFingerprint)
	if site.Visibility.AEO.Enabled && site.Visibility.AEO.LLMsFullEnabled {
		fmt.Fprintf(&sb, "- **Full Content Digest:** `%s`\n", joinPublicURL(contract.Site.BaseURL, "/llms-full.txt"))
	}
	if site.Visibility.SEO.Sitemap.Enabled {
		fmt.Fprintf(&sb, "- **Sitemap XML:** `%s`\n", joinPublicURL(contract.Site.BaseURL, "/sitemap.xml"))
	}
	if site.Visibility.SEO.RSS.Enabled {
		fmt.Fprintf(&sb, "- **RSS Feed:** `%s`\n", joinPublicURL(contract.Site.BaseURL, "/rss.xml"))
	}

	if strings.TrimSpace(contract.Site.Instruction) != "" {
		sb.WriteString("\n## Site Instruction\n\n")
		sb.WriteString(strings.TrimSpace(contract.Site.Instruction))
		sb.WriteString("\n")
	}

	filteredPTs := make([]schema.PostType, 0, len(contract.PostTypes))
	for _, pt := range contract.PostTypes {
		if key != nil && len(key.AllowedPostTypes) > 0 && !auth.APIKeyAllowsPostType(key.AllowedPostTypes, pt.Slug, "read") {
			continue
		}
		filteredPTs = append(filteredPTs, pt)
	}
	sort.Slice(filteredPTs, func(i, j int) bool { return filteredPTs[i].Slug < filteredPTs[j].Slug })

	sb.WriteString("\n## Post Types\n\n")
	if len(filteredPTs) == 0 {
		sb.WriteString("_No post types defined yet._\n")
	} else {
		for _, pt := range filteredPTs {
			caps := formatCapabilitiesSummary(pt.Capabilities)
			summary := summarizeOneLine(pt.Instruction, 180)
			if summary != "" {
				fmt.Fprintf(&sb, "- `%s` (%s; capabilities: %s): %s\n", pt.Slug, pt.EffectiveKind(), caps, summary)
			} else {
				fmt.Fprintf(&sb, "- `%s` (%s; capabilities: %s)\n", pt.Slug, pt.EffectiveKind(), caps)
			}
		}
	}

	visibleComps := filterComponentsForKey(contract.Components, filteredPTs, key)
	if len(visibleComps) > 0 {
		sb.WriteString("\n## Reusable Components\n\n")
		for _, c := range visibleComps {
			summary := summarizeOneLine(c.Instruction, 180)
			if summary != "" {
				fmt.Fprintf(&sb, "- `%s` (%s): %s\n", c.Slug, c.Label, summary)
			} else {
				fmt.Fprintf(&sb, "- `%s` (%s)\n", c.Slug, c.Label)
			}
		}
	}

	sb.WriteString("\n## Agent Plane & MCP Endpoints\n\n")
	sb.WriteString("- Discovery JSON: `GET /.well-known/agent-cms.json`\n")
	sb.WriteString("- Tailored Skill Prompt (requires API key): `GET /agent/v1/prompt`\n")
	sb.WriteString("- Streamable HTTP MCP Server (requires API key): `POST /mcp`\n")
	sb.WriteString("- Site Schema: `GET /agent/v1/schema`\n")
	sb.WriteString("- Post Type Schema: `GET /agent/v1/schema/{postType}`\n")
	sb.WriteString("- Site Settings & AI Brief: `GET/PATCH /agent/v1/site`\n")
	sb.WriteString("- SEO & AEO Visibility: `GET/PATCH /agent/v1/visibility`\n")
	sb.WriteString("- Redirects: `GET/POST/DELETE /agent/v1/redirects`\n")
	sb.WriteString("- Entries: `GET/POST /agent/v1/collections/{postType}/entries`\n")
	sb.WriteString("- Media: `GET/POST /agent/v1/media`\n")

	return sb.String(), nil
}

// RenderAgentPrompt renders a crisp, copy-pasteable SKILL.md / system prompt dynamically tailored
// to the site schema, reusable components, authoring contracts, and caller API key boundaries.
func (e *Engine) RenderAgentPrompt(ctx context.Context, siteSlug string, key *domain.APIKey) (*AgentPromptResult, error) {
	contract, err := e.GetSiteSchema(ctx, siteSlug)
	if err != nil {
		return nil, err
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "# OvertCMS Agent Skill — %s (`%s`)\n\n", contract.Site.Name, contract.Site.Slug)
	sb.WriteString("## Site Context\n\n")
	if contract.Site.BaseURL != "" {
		fmt.Fprintf(&sb, "- **Base URL:** %s\n", contract.Site.BaseURL)
	}
	fmt.Fprintf(&sb, "- **Timezone:** `%s`\n", contract.Site.Timezone)
	fmt.Fprintf(&sb, "- **Default Locale:** `%s` | **Locales:** `%s`\n", contract.Site.DefaultLocale, strings.Join(contract.Site.Locales, "`, `"))
	fmt.Fprintf(&sb, "- **Schema Version:** `%d`\n", contract.SchemaVersion)
	fmt.Fprintf(&sb, "- **Schema Fingerprint:** `%s`\n", contract.SchemaFingerprint)

	if strings.TrimSpace(contract.Site.Instruction) != "" {
		sb.WriteString("\n### Editorial & Site Instruction\n\n")
		sb.WriteString(strings.TrimSpace(contract.Site.Instruction))
		sb.WriteString("\n")
	}

	// API Key Boundaries
	sb.WriteString("\n## Your API Key Permissions & Boundaries\n\n")
	if key != nil {
		effectiveScopes := key.Scopes
		if len(effectiveScopes) == 0 {
			if presetScopes, ok := auth.PresetScopes(key.Preset); ok {
				effectiveScopes = presetScopes
			}
		}
		fmt.Fprintf(&sb, "- **Key Name:** %s (`%s`)\n", key.Name, key.KeyPrefix)
		fmt.Fprintf(&sb, "- **Preset:** `%s`\n", key.Preset)
		fmt.Fprintf(&sb, "- **Scopes:** `%s`\n", strings.Join(effectiveScopes, "`, `"))

		canWrite := auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeEntriesWrite)
		canPublish := auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeEntriesPublish)
		canDelete := auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeEntriesDelete)
		canMediaWrite := auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeMediaWrite)
		canSchemaWrite := auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeSchemaWrite)
		canSiteWrite := auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeSiteWrite)

		sb.WriteString("\n### Explicit Capabilities for This Key\n\n")
		fmt.Fprintf(&sb, "- Draft & Edit Entries: **%s**\n", allowedLabel(canWrite))
		fmt.Fprintf(&sb, "- Publish / Schedule / Unpublish / Archive Entries: **%s**\n", allowedLabel(canPublish))
		fmt.Fprintf(&sb, "- Trash / Delete Entries: **%s**\n", allowedLabel(canDelete))
		fmt.Fprintf(&sb, "- Upload / Sideload Media: **%s**\n", allowedLabel(canMediaWrite))
		fmt.Fprintf(&sb, "- Manage Schema (Post Types & Components): **%s**\n", allowedLabel(canSchemaWrite))
		fmt.Fprintf(&sb, "- Manage Site Settings, SEO/AEO Visibility & Redirects: **%s**\n", allowedLabel(canSiteWrite))
	} else {
		sb.WriteString("- **Preset:** `unrestricted_dev` (auth disabled)\n")
	}

	// Accessible Post Types (filtered by allowedPostTypes)
	sb.WriteString("\n## Accessible Post Types\n\n")
	pts := append([]schema.PostType(nil), contract.PostTypes...)
	sort.Slice(pts, func(i, j int) bool { return pts[i].Slug < pts[j].Slug })

	accessiblePTs := make([]schema.PostType, 0, len(pts))
	for _, pt := range pts {
		if key != nil && !auth.APIKeyAllowsPostType(key.AllowedPostTypes, pt.Slug, "read") {
			continue
		}
		accessiblePTs = append(accessiblePTs, pt)
		access := "read/write"
		if key != nil && !auth.APIKeyAllowsPostType(key.AllowedPostTypes, pt.Slug, "write") {
			access = "read-only"
		}
		fmt.Fprintf(&sb, "### `%s` (%s — %s)\n\n", pt.Slug, pt.EffectiveKind(), access)
		if pt.URLTemplate != "" {
			fmt.Fprintf(&sb, "- **URL Template:** `%s`\n", pt.URLTemplate)
		}
		fmt.Fprintf(&sb, "- **Capabilities:** %s\n", formatCapabilitiesSummary(pt.Capabilities))
		if strings.TrimSpace(pt.Instruction) != "" {
			fmt.Fprintf(&sb, "- **Instruction:** %s\n", strings.TrimSpace(pt.Instruction))
		}
		if len(pt.Fields) > 0 {
			sb.WriteString("- **Fields:**\n")
			for _, f := range pt.Fields {
				meta := formatFieldPromptMeta(f)
				if strings.TrimSpace(f.Instruction) != "" {
					fmt.Fprintf(&sb, "  - `%s` (`%s`, %s): %s\n", f.Key, f.Type, meta, strings.TrimSpace(f.Instruction))
				} else {
					fmt.Fprintf(&sb, "  - `%s` (`%s`, %s)\n", f.Key, f.Type, meta)
				}
			}
		}
		sb.WriteString("\n")
	}
	if len(accessiblePTs) == 0 {
		sb.WriteString("_No accessible post types for this key._\n\n")
	}

	// Reusable Components (filtered to transitive closure of accessible post types for restricted keys)
	visibleComps := filterComponentsForKey(contract.Components, accessiblePTs, key)
	if len(visibleComps) > 0 {
		sb.WriteString("## Reusable Components & Inline `<cms-block>` Rules\n\n")
		sb.WriteString("Embed reusable components inside `rich_html` fields using:\n")
		sb.WriteString("```html\n<cms-block type=\"<component-slug>\" data-props='{\"key\":\"value\"}'></cms-block>\n```\n\n")
		for _, c := range visibleComps {
			fmt.Fprintf(&sb, "- **`%s`** (%s)", c.Slug, c.Label)
			if !c.IsAIWritable() {
				sb.WriteString(" [aiWritable=false]")
			}
			if strings.TrimSpace(c.Instruction) != "" {
				fmt.Fprintf(&sb, ": %s", strings.TrimSpace(c.Instruction))
			}
			sb.WriteString("\n")
			for _, f := range c.Fields {
				meta := formatFieldPromptMeta(f)
				fmt.Fprintf(&sb, "  - prop `%s` (`%s`, %s)", f.Key, f.Type, meta)
				if strings.TrimSpace(f.Instruction) != "" {
					fmt.Fprintf(&sb, ": %s", strings.TrimSpace(f.Instruction))
				}
				sb.WriteString("\n")
			}
		}
		sb.WriteString("\n")
	}

	// Authoring & Protocol Contracts
	sb.WriteString("## Mandatory Authoring & Safety Contracts\n\n")
	sb.WriteString("1. **Canonical HTML5:** Write clean semantic HTML5 in `rich_html` fields. Never use placeholder links (`#`, `TODO`, `example.com`) or disallowed tags. Validate `<cms-block type=\"...\" data-props='...'>` props against the component schema above.\n")
	sb.WriteString("2. **Surgical Edits (`bodyPatches`):** Prefer `bodyPatches` (`replace_exact`, `append_after`, `prepend_before`) when editing large `rich_html` fields instead of resending the entire HTML body.\n")
	sb.WriteString("3. **Null Semantics (`clearFields`):** On `PATCH`, omitted keys and `null` values mean **unchanged** (`null` does NOT wipe fields). To clear an optional field, pass `clearFields: [\"fieldKey\"]`.\n")
	sb.WriteString("4. **Optimistic Locking (`expectedVersion`):** Always pass `expectedVersion` (or `If-Match` ETag) when updating or transitioning an entry.\n")
	sb.WriteString("5. **Idempotency (`Idempotency-Key`):** Send a unique `Idempotency-Key` header on every mutating request so retries are safely deduplicated.\n")
	sb.WriteString("6. **Schema Drift Protection (`If-Schema-Fingerprint`):** Send `If-Schema-Fingerprint: " + contract.SchemaFingerprint + "` on writes; if you receive `409 schema_drift_detected`, re-fetch `/agent/v1/schema` or call `cms_get_context`.\n")
	sb.WriteString("7. **Live Takedowns:** Unpublishing, archiving, or trashing a `published` entry requires `confirmUnpublish: true`.\n")
	sb.WriteString("8. **MCP Transport:** Streamable HTTP JSON-RPC 2.0 MCP server is available at `POST /mcp` using the same `Authorization: Bearer ocms_...` API key.\n")

	return &AgentPromptResult{
		Prompt:            sb.String(),
		SchemaVersion:     contract.SchemaVersion,
		SchemaFingerprint: contract.SchemaFingerprint,
	}, nil
}

func formatCapabilitiesSummary(c schema.PostTypeCapabilities) string {
	var parts []string
	if c.Draft {
		parts = append(parts, "draft")
	}
	if c.Publish {
		parts = append(parts, "publish")
	}
	if c.Schedule {
		parts = append(parts, "schedule")
	}
	if c.Delete {
		parts = append(parts, "delete")
	}
	if c.Localize {
		parts = append(parts, "localize")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}

func summarizeOneLine(s string, maxLen int) string {
	s = strings.TrimSpace(strings.Join(strings.Fields(s), " "))
	if len(s) <= maxLen {
		return s
	}
	return strings.TrimSpace(s[:maxLen-1]) + "…"
}

func allowedLabel(ok bool) string {
	if ok {
		return "ALLOWED"
	}
	return "FORBIDDEN"
}

func formatFieldPromptMeta(f schema.FieldDefinition) string {
	req := "optional"
	if f.Required {
		reqOn := f.RequiredOn
		if reqOn == "" {
			reqOn = "publish"
		}
		req = "required on " + reqOn
	}
	var notes []string
	if f.ReadOnly {
		notes = append(notes, "readOnly")
	}
	if !f.IsWritable() {
		notes = append(notes, "writable=false")
	}
	if !f.IsAIWritable() {
		notes = append(notes, "aiWritable=false")
	}
	if f.Deprecated {
		if f.ReplacedBy != "" {
			notes = append(notes, "deprecated (replacedBy="+f.ReplacedBy+")")
		} else {
			notes = append(notes, "deprecated")
		}
	}
	if f.Unique {
		notes = append(notes, "unique")
	}
	if f.Filterable {
		notes = append(notes, "filterable")
	}
	if f.Sortable {
		notes = append(notes, "sortable")
	}
	if f.Type == schema.FieldTypeReference {
		if len(f.Constraints.Targets) > 0 {
			notes = append(notes, "targets="+strings.Join(f.Constraints.Targets, "|"))
		}
		if f.SearchEndpoint != "" {
			notes = append(notes, "options=`GET "+f.SearchEndpoint+"?q=...`")
		}
	}
	if f.Type == schema.FieldTypeRichHTML && len(f.Constraints.AllowedComponents) > 0 {
		notes = append(notes, "allowedComponents="+strings.Join(f.Constraints.AllowedComponents, ","))
	}
	if len(notes) == 0 {
		return req
	}
	return req + "; " + strings.Join(notes, "; ")
}

// FilterComponentsForAccessiblePostTypes returns the sorted components visible to key:
// all components for unrestricted keys, or the transitive closure of components referenced
// by accessiblePTs when key restricts AllowedPostTypes.
func FilterComponentsForAccessiblePostTypes(allComps []schema.Component, accessiblePTs []schema.PostType, key *domain.APIKey) []schema.Component {
	return filterComponentsForKey(allComps, accessiblePTs, key)
}

func filterComponentsForKey(allComps []schema.Component, accessiblePTs []schema.PostType, key *domain.APIKey) []schema.Component {
	if len(allComps) == 0 {
		return nil
	}
	if key == nil || len(key.AllowedPostTypes) == 0 {
		comps := append([]schema.Component(nil), allComps...)
		sort.Slice(comps, func(i, j int) bool { return comps[i].Slug < comps[j].Slug })
		return comps
	}
	if _, wildcard := key.AllowedPostTypes["*"]; wildcard {
		comps := append([]schema.Component(nil), allComps...)
		sort.Slice(comps, func(i, j int) bool { return comps[i].Slug < comps[j].Slug })
		return comps
	}
	compMap := componentSliceToMap(allComps)
	var allFields []schema.FieldDefinition
	for _, pt := range accessiblePTs {
		allFields = append(allFields, pt.Fields...)
	}
	return collectTransitiveComponents(allFields, compMap)
}
