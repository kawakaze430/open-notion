import assert from "node:assert/strict";
import { after, test } from "node:test";
import { startGateway } from "./local-gateway.mjs";

const gateway = await startGateway();
after(() => gateway.close());

function post(path, body, token = gateway.token, signal) {
  return fetch(gateway.url + "/v1/" + path, {
    method: "POST",
    headers: { authorization: "Bearer " + token },
    body: JSON.stringify(body),
    signal,
  });
}

function request(path, text, tools = []) {
  const key = path === "messages" ? "messages" : "input";
  return {
    model: "fixture",
    stream: true,
    [key]: [{ role: "user", content: [{ type: "text", text }] }],
    tools: tools.map((name) => ({ name, type: "function" })),
  };
}

async function stream(path, body) {
  const res = await post(path, body);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /event-stream/);
  return (await res.text())
    .split("\n")
    .filter((line) => line.startsWith("data: "))
    .map((line) => JSON.parse(line.slice(6)));
}

test("only accepts authenticated, well-formed requests on loopback", async () => {
  assert.equal(new URL(gateway.url).hostname, "127.0.0.1");
  assert.equal((await post("responses", {}, "invalid")).status, 401);
  assert.equal((await post("responses", {})).status, 400);
  assert.equal((await post("missing", { input: [] })).status, 404);
});

test("Claude receives one shell call and a final text turn", async () => {
  const body = request("messages", "Read target.txt", ["Bash"]);
  const events = await stream("messages", body);
  assert.equal(events[1].content_block.name, "Bash");
  assert.match(JSON.parse(events[2].delta.partial_json).command, /FOO/);
  assert.equal(events.at(-2).delta.stop_reason, "tool_use");
  body.messages.push({ role: "user", content: [{ type: "tool_result" }] });
  const done = await stream("messages", body);
  assert.equal(done.at(-2).delta.stop_reason, "end_turn");
  assert.ok(done.at(-2).usage.output_tokens > 0);
});

test("Codex calls an advertised tool once and preserves usage", async () => {
  const body = request("responses", "Read target.txt", ["exec_command"]);
  const events = await stream("responses", body);
  const call = events.at(-1).response.output[0];
  assert.equal(call.name, "exec_command");
  assert.match(JSON.parse(call.arguments).cmd, /FOO/);
  body.input.push({ type: "function_call_output", call_id: call.call_id });
  const done = await stream("responses", body);
  assert.equal(done.at(-1).type, "response.completed");
  assert.equal(done.at(-1).response.output[0].type, "message");
  const usage = done.at(-1).response.usage;
  assert.equal(usage.total_tokens, usage.input_tokens + usage.output_tokens);
});

test("question availability follows the plan tool list", async () => {
  const body = request("responses", "Call request_user_input once");
  const normal = await stream("responses", body);
  assert.equal(normal.at(-1).response.output[0].type, "message");
  body.tools.push({ name: "request_user_input" });
  const plan = await stream("responses", body);
  assert.equal(plan.at(-1).response.output[0].name, "request_user_input");
});

test("compaction reflects the large input and returns a summary", async () => {
  const body = request("responses", "reference ".repeat(8000));
  const events = await stream("responses", body);
  assert.ok(events.at(-1).response.usage.input_tokens > 16000);
  const compact = await post("responses/compact", body);
  assert.equal((await compact.json()).output[0].type, "compaction");
});

for (const path of ["messages", "responses"]) {
  test(path + " delivers structured output", async () => {
    const body = request(path, "What is the capital of France?");
    const events = await stream(path, body);
    const text = events.find((event) => event.delta?.text)?.delta.text;
    const result = text ?? events.at(-1).response.output[0].content[0].text;
    assert.deepEqual(JSON.parse(result), { capital: "Paris" });
  });

  test(path + " aborts a held stream and accepts the follow-up", async () => {
    const controller = new AbortController();
    const body = request(path, "Count up from 1");
    const res = await post(path, body, gateway.token, controller.signal);
    const reader = res.body.getReader();
    assert.equal((await reader.read()).done, false);
    controller.abort();
    await assert.rejects(reader.read(), { name: "AbortError" });
    const events = await stream(path, request(path, "Stop. Reply with OK"));
    assert.match(events.at(-1).type, /message_stop|response.completed/);
  });
}
