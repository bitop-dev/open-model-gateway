// Image edits through the official OpenAI client (#50): `images.edit` with
// one image, with several and a mask, and the refusals a client sees for an
// option outside the gateway's subset. The gateway answers base64 images.
import assert from "node:assert/strict";
import OpenAI, { toFile } from "openai";

const base = process.env.SDK_TEST_BASE_URL;
assert.equal(new URL(base).hostname, "127.0.0.1");
const png = Buffer.from(process.env.SDK_TEST_PNG_BASE64, "base64");
const client = new OpenAI({ apiKey: process.env.SDK_TEST_API_KEY, baseURL: `${base}/v1`, maxRetries: 0 });
const mask = Buffer.from(process.env.SDK_TEST_MASK_BASE64, "base64");
const file = (name) => toFile(png, name, { type: "image/png" });

const one = await client.images.edit({ model: "company/smart", prompt: "add a hat", image: await file("a.png") });
assert.equal(one.data.length, 1);
assert.equal(one.data[0].b64_json, process.env.SDK_TEST_PNG_BASE64);
assert.deepEqual(one.usage, { input_tokens: 300, output_tokens: 600, total_tokens: 900 });

const two = await client.images.edit({
  model: "company/smart", prompt: "add a hat", n: 1, size: "1024x1024", quality: "low",
  image: [await file("a.png"), await file("b.png")], mask: await toFile(mask, "mask.png", { type: "image/png" }),
});
assert.equal(two.data.length, 1);

for (const [extra, field] of [[{ background: "transparent" }, "background"], [{ input_fidelity: "high" }, "input_fidelity"]]) {
  await assert.rejects(
    client.images.edit({ model: "company/smart", prompt: "p", image: await file("a.png"), ...extra }),
    (error) => error.status === 400 && error.error?.message === field,
  );
}
await assert.rejects(
  client.images.edit({ model: "company/smart", prompt: "p", image: await file("a.png"), response_format: "url" }),
  (error) => error.status === 400 && error.code === "unsupported_capability",
);
console.log("ok");
