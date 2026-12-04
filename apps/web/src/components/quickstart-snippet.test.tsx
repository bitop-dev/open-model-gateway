import { describe, expect, it } from "vitest";
import { buildQuickstartSnippets, QuickstartSnippet } from "./quickstart-snippet";
import { markup } from "../lib/test-fixtures";

describe("QuickstartSnippet", () => {
  it("builds OpenAI-compatible cURL, Python, and TypeScript snippets using a placeholder key", () => {
    const snippets = buildQuickstartSnippets("https://api.bitop.dev/v1", "claude-sonnet-5-5", ["chat_completions"]);
    expect(snippets.map(s => s.id)).toEqual(["curl", "python", "typescript"]);
    for (const s of snippets) {
      expect(s.code).toContain("claude-sonnet-5-5");
      expect(s.code).toContain("OMG_API_KEY");
      expect(s.code).toContain("https://api.bitop.dev/v1");
    }
  });

  it("adapts to Anthropic Messages, Embeddings, and Images protocols", () => {
    const messages = buildQuickstartSnippets("https://api.bitop.dev/v1", "claude-opus-5-5", ["messages"]);
    expect(messages[0]!.code).toContain("https://api.bitop.dev/v1/messages");
    expect(messages[1]!.code).toContain('base_url="https://api.bitop.dev"');

    const embeddings = buildQuickstartSnippets("https://api.bitop.dev/v1", "text-embedding-4", ["embeddings"]);
    expect(embeddings[0]!.code).toContain("https://api.bitop.dev/v1/embeddings");

    const images = buildQuickstartSnippets("https://api.bitop.dev/v1", "flux-3-image", ["images"]);
    expect(images[0]!.code).toContain("https://api.bitop.dev/v1/images/generations");

    const rerank = buildQuickstartSnippets("https://api.bitop.dev/v1", "cohere/rerank-5-fast", ["rerank"]);
    expect(rerank[0]!.code).toContain("https://api.bitop.dev/v1/rerank");

    const speech = buildQuickstartSnippets("https://api.bitop.dev/v1", "tts-1", ["audio_speech"]);
    expect(speech[0]!.code).toContain("https://api.bitop.dev/v1/audio/speech");

    const unsupported = buildQuickstartSnippets("https://api.bitop.dev/v1", "sora-2", ["videos"]);
    expect(unsupported).toEqual([]);
    expect(markup(<QuickstartSnippet model="sora-2" protocols={["videos"]} />)).toBe("");
  });

  it("renders a copyable Bitop CodeBlock with protocol tabs", () => {
    const html = markup(<QuickstartSnippet model="gpt-6-luna" protocols={["chat_completions"]} />);
    expect(html).toContain("cURL");
    expect(html).toContain("Python");
    expect(html).toContain("TypeScript");
    expect(html).toContain("gpt-6-luna");
    expect(html).toContain("Copy Bash code");
  });
});
