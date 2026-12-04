/*
 * Copyable SDK and cURL quickstart snippets using Bitop's CodeBlock.
 * Snippets always use a placeholder environment variable ($OMG_API_KEY) and
 * never embed a real credential.
 */
import { useState } from "react";
import type { ModelProtocol } from "../lib/api";
import { anthropicBaseUrl, inferenceEndpoint } from "../lib/inference-url";
import { useInferenceBaseUrl } from "./ui";
import { CodeBlock } from "./ui/code-block/code-block";
import { Tabs, TabsList, Tab, TabsPanel } from "./ui/tabs/tabs";
import s from "../pages/shared.module.css";

type SnippetSpec = { id: string; label: string; language: string; code: string };

/** Build copyable cURL / Python / TypeScript examples for the model's primary supported protocol. */
export function buildQuickstartSnippets(base: string, model: string, protocols: readonly ModelProtocol[] = ["chat_completions"]): SnippetSpec[] {
  const safeModel = model || "model-name";
  const has = (p: ModelProtocol) => protocols.includes(p);

  if (has("chat_completions")) {
    const endpoint = inferenceEndpoint("/v1/chat/completions", base);
    return [
      {
        id: "curl",
        label: "cURL",
        language: "bash",
        code: `curl ${endpoint} \\\n  -H "Authorization: Bearer $OMG_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify({ model: safeModel, messages: [{ role: "user", content: "Hello!" }] })}'`,
      },
      {
        id: "python",
        label: "Python",
        language: "python",
        code: `import os\nfrom openai import OpenAI\n\nclient = OpenAI(\n    base_url=${JSON.stringify(base)},\n    api_key=os.environ["OMG_API_KEY"],\n)\n\nresponse = client.chat.completions.create(\n    model=${JSON.stringify(safeModel)},\n    messages=[{"role": "user", "content": "Hello!"}],\n)\nprint(response.choices[0].message.content)`,
      },
      {
        id: "typescript",
        label: "TypeScript",
        language: "ts",
        code: `import OpenAI from "openai";\n\nconst client = new OpenAI({\n  baseURL: ${JSON.stringify(base)},\n  apiKey: process.env.OMG_API_KEY,\n});\n\nconst response = await client.chat.completions.create({\n  model: ${JSON.stringify(safeModel)},\n  messages: [{ role: "user", content: "Hello!" }],\n});\nconsole.log(response.choices[0]?.message.content);`,
      },
    ];
  }

  if (has("messages")) {
    const endpoint = inferenceEndpoint("/v1/messages", base);
    const anthBase = anthropicBaseUrl(base);
    return [
      {
        id: "curl",
        label: "cURL",
        language: "bash",
        code: `curl ${endpoint} \\\n  -H "Authorization: Bearer $OMG_API_KEY" \\\n  -H "anthropic-version: 2023-06-01" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify({ model: safeModel, max_tokens: 1024, messages: [{ role: "user", content: "Hello!" }] })}'`,
      },
      {
        id: "python",
        label: "Python",
        language: "python",
        code: `import os\nimport anthropic\n\nclient = anthropic.Anthropic(\n    base_url=${JSON.stringify(anthBase)},\n    api_key=os.environ["OMG_API_KEY"],\n)\n\nmessage = client.messages.create(\n    model=${JSON.stringify(safeModel)},\n    max_tokens=1024,\n    messages=[{"role": "user", "content": "Hello!"}],\n)\nprint(message.content)`,
      },
      {
        id: "typescript",
        label: "TypeScript",
        language: "ts",
        code: `import Anthropic from "@anthropic-ai/sdk";\n\nconst client = new Anthropic({\n  baseURL: ${JSON.stringify(anthBase)},\n  apiKey: process.env.OMG_API_KEY,\n});\n\nconst message = await client.messages.create({\n  model: ${JSON.stringify(safeModel)},\n  max_tokens: 1024,\n  messages: [{ role: "user", content: "Hello!" }],\n});\nconsole.log(message.content);`,
      },
    ];
  }

  if (has("embeddings")) {
    const endpoint = inferenceEndpoint("/v1/embeddings", base);
    return [
      {
        id: "curl",
        label: "cURL",
        language: "bash",
        code: `curl ${endpoint} \\\n  -H "Authorization: Bearer $OMG_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify({ model: safeModel, input: "Hello world" })}'`,
      },
      {
        id: "python",
        label: "Python",
        language: "python",
        code: `import os\nfrom openai import OpenAI\n\nclient = OpenAI(\n    base_url=${JSON.stringify(base)},\n    api_key=os.environ["OMG_API_KEY"],\n)\n\nresult = client.embeddings.create(\n    model=${JSON.stringify(safeModel)},\n    input="Hello world",\n)\nprint(len(result.data[0].embedding))`,
      },
    ];
  }

  if (has("images")) {
    const endpoint = inferenceEndpoint("/v1/images/generations", base);
    return [
      {
        id: "curl",
        label: "cURL",
        language: "bash",
        code: `curl ${endpoint} \\\n  -H "Authorization: Bearer $OMG_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify({ model: safeModel, prompt: "A minimalist mountain landscape at dawn" })}'`,
      },
      {
        id: "python",
        label: "Python",
        language: "python",
        code: `import os\nfrom openai import OpenAI\n\nclient = OpenAI(\n    base_url=${JSON.stringify(base)},\n    api_key=os.environ["OMG_API_KEY"],\n)\n\nimage = client.images.generate(\n    model=${JSON.stringify(safeModel)},\n    prompt="A minimalist mountain landscape at dawn",\n)\nprint(image.data[0])`,
      },
    ];
  }

  if (has("responses")) {
    const endpoint = inferenceEndpoint("/v1/responses", base);
    return [
      {
        id: "curl",
        label: "cURL",
        language: "bash",
        code: `curl ${endpoint} \\\n  -H "Authorization: Bearer $OMG_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify({ model: safeModel, input: "Hello!" })}'`,
      },
    ];
  }

  if (has("audio_transcriptions")) {
    const endpoint = inferenceEndpoint("/v1/audio/transcriptions", base);
    return [
      {
        id: "curl",
        label: "cURL",
        language: "bash",
        code: `curl ${endpoint} \\\n  -H "Authorization: Bearer $OMG_API_KEY" \\\n  -F model=${JSON.stringify(safeModel)} \\\n  -F file=@audio.mp3`,
      },
    ];
  }

  if (has("audio_speech")) {
    const endpoint = inferenceEndpoint("/v1/audio/speech", base);
    return [
      {
        id: "curl",
        label: "cURL",
        language: "bash",
        code: `curl ${endpoint} \\\n  -H "Authorization: Bearer $OMG_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify({ model: safeModel, input: "Hello!", voice: "alloy" })}' \\\n  --output speech.mp3`,
      },
    ];
  }

  if (has("rerank")) {
    const endpoint = inferenceEndpoint("/v1/rerank", base);
    return [
      {
        id: "curl",
        label: "cURL",
        language: "bash",
        code: `curl ${endpoint} \\\n  -H "Authorization: Bearer $OMG_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify({ model: safeModel, query: "What is the gateway?", documents: ["Open Model Gateway routes LLM traffic."] })}'`,
      },
    ];
  }

  return [];
}

export function QuickstartSnippet({ model, protocols }: { model: string; protocols?: readonly ModelProtocol[] }) {
  const base = useInferenceBaseUrl();
  const snippets = buildQuickstartSnippets(base, model, protocols);
  const [tab, setTab] = useState(snippets[0]?.id ?? "");
  if (snippets.length === 0) return null;
  const active = snippets.some(item => item.id === tab) ? tab : snippets[0]!.id;

  if (snippets.length === 1) {
    const only = snippets[0]!;
    return <CodeBlock code={only.code} language={only.language} filename={only.label} />;
  }

  return (
    <Tabs value={active} onValueChange={v => setTab(String(v))}>
      <TabsList variant="pills" aria-label="Quickstart examples">
        {snippets.map(item => <Tab key={item.id} value={item.id}>{item.label}</Tab>)}
      </TabsList>
      {snippets.map(item => (
        <TabsPanel key={item.id} value={item.id} className={s.list}>
          <CodeBlock code={item.code} language={item.language} filename={item.label} />
        </TabsPanel>
      ))}
    </Tabs>
  );
}
