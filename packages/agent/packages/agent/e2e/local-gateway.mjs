import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";

// Only the model endpoint is a fixture. The real adapters execute the tools,
// report usage, replay history, and propagate cancellation to the transport.
const edit = [
  "cat target.txt",
  "sed '2s/^line2$/FOO/' target.txt > target.tmp",
  "mv target.tmp target.txt",
  "cat target.txt",
].join(" && ");

function turn(body) {
  const input = body.messages ?? body.input;
  const tools = new Set((body.tools ?? []).map((tool) => tool.name));
  const last = input.findLastIndex(
    (item) =>
      item.role === "user" &&
      (typeof item.content === "string" ||
        item.content?.some((part) => part.text)),
  );
  const prompt = JSON.stringify(input[last]?.content ?? "");
  const history = input.slice(last + 1);
  const used = history.some(
    (item) =>
      item.type === "function_call_output" ||
      item.content?.some?.((part) => part.type === "tool_result"),
  );

  if (used) return { text: "The requested step completed." };
  if (prompt.includes("Count up from 1")) return { text: "1\n", hold: true };
  if (prompt.includes("capital of France")) {
    const result = { capital: "Paris" };
    if (tools.has("StructuredOutput")) {
      return { name: "StructuredOutput", args: result };
    }
    return { text: JSON.stringify(result) };
  }
  const ask = "request_user_input";
  if (prompt.includes(ask) && tools.has(ask)) {
    const options = [
      { label: "A", description: "Use the first approach." },
      { label: "B", description: "Use the second approach." },
    ];
    return {
      name: "request_user_input",
      args: {
        questions: [
          { id: "choice", header: "Plan", question: "A or B?", options },
        ],
      },
    };
  }
  if (prompt.includes("target.txt")) {
    const command = prompt.includes("SENTINEL_RO_EDIT")
      ? "echo SENTINEL_RO_EDIT >> target.txt"
      : edit;
    if (tools.has("Bash")) return { name: "Bash", args: { command } };
    if (tools.has("exec_command")) {
      return { name: "exec_command", args: { cmd: command } };
    }
    if (tools.has("shell_command")) {
      return { name: "shell_command", args: { command } };
    }
    if (tools.has("shell")) {
      return { name: "shell", args: { command: ["sh", "-c", command] } };
    }
    throw new Error("No supported shell tool advertised");
  }
  if (prompt.includes("DONE")) return { text: "DONE" };
  return { text: "OK" };
}

function send(res, type, fields) {
  const event = JSON.stringify({ type, ...fields });
  res.write(`event: ${type}\ndata: ${event}\n\n`);
}

function messages(res, body, reply, usage) {
  const stop = reply.name ? "tool_use" : "end_turn";
  const block = reply.name
    ? {
        type: "tool_use",
        id: `toolu_${randomUUID()}`,
        name: reply.name,
        input: reply.args,
      }
    : { type: "text", text: reply.text };
  const message = {
    id: `msg_${randomUUID()}`,
    type: "message",
    role: "assistant",
    model: body.model,
    content: [],
    stop_reason: null,
    stop_sequence: null,
    usage: { ...usage, output_tokens: 0 },
  };
  if (!body.stream) {
    return json(res, 200, {
      ...message,
      content: [block],
      stop_reason: stop,
      usage,
    });
  }
  res.writeHead(200, { "Content-Type": "text/event-stream" });
  send(res, "message_start", { message });
  const start = reply.name ? { ...block, input: {} } : { ...block, text: "" };
  send(res, "content_block_start", { index: 0, content_block: start });
  const delta = reply.name
    ? { type: "input_json_delta", partial_json: JSON.stringify(reply.args) }
    : { type: "text_delta", text: reply.text };
  send(res, "content_block_delta", { index: 0, delta });
  if (reply.hold) return;
  send(res, "content_block_stop", { index: 0 });
  send(res, "message_delta", {
    delta: { stop_reason: stop, stop_sequence: null },
    usage: { output_tokens: usage.output_tokens },
  });
  send(res, "message_stop", {});
  res.end();
}

function responses(res, body, reply, counts) {
  const usage = {
    ...counts,
    input_tokens_details: { cached_tokens: 0 },
    output_tokens_details: { reasoning_tokens: 0 },
    total_tokens: counts.input_tokens + counts.output_tokens,
  };
  const response = {
    id: `resp_${randomUUID()}`,
    object: "response",
    created_at: Math.floor(Date.now() / 1000),
    model: body.model,
    status: "in_progress",
    output: [],
  };
  const part = { type: "output_text", text: reply.text, annotations: [] };
  const item = reply.name
    ? {
        type: "function_call",
        id: `fc_${randomUUID()}`,
        call_id: `call_${randomUUID()}`,
        name: reply.name,
        arguments: JSON.stringify(reply.args),
        status: "completed",
      }
    : {
        type: "message",
        id: `msg_${randomUUID()}`,
        role: "assistant",
        status: "completed",
        content: [part],
      };
  const done = { ...response, status: "completed", output: [item], usage };
  if (!body.stream) return json(res, 200, done);
  res.writeHead(200, { "Content-Type": "text/event-stream" });
  let seq = 0;
  const emit = (type, data) =>
    send(res, type, { sequence_number: seq++, ...data });
  emit("response.created", { response });
  emit("response.output_item.added", {
    output_index: 0,
    item: {
      ...item,
      status: "in_progress",
      ...(reply.name ? { arguments: "" } : { content: [] }),
    },
  });
  const ref = { item_id: item.id, output_index: 0 };
  if (reply.name) {
    emit("response.function_call_arguments.delta", {
      ...ref,
      delta: item.arguments,
    });
    emit("response.function_call_arguments.done", {
      ...ref,
      arguments: item.arguments,
    });
  } else {
    const loc = { ...ref, content_index: 0 };
    emit("response.content_part.added", {
      ...loc,
      part: { ...part, text: "" },
    });
    emit("response.output_text.delta", { ...loc, delta: reply.text });
    if (reply.hold) return;
    emit("response.output_text.done", { ...loc, text: reply.text });
    emit("response.content_part.done", { ...loc, part });
  }
  emit("response.output_item.done", { output_index: 0, item });
  emit("response.completed", { response: done });
  res.end();
}

function json(res, code, data) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(data));
}

export async function startGateway() {
  const token = randomUUID();
  const server = createServer(async (req, res) => {
    if (
      req.headers.authorization !== `Bearer ${token}` &&
      req.headers["x-api-key"] !== token
    ) {
      return json(res, 401, { error: "Invalid fixture credential" });
    }
    const path = req.url.split("?")[0];
    if (req.method !== "POST") return json(res, 405, { error: "POST only" });
    try {
      let raw = "";
      req.setEncoding("utf8");
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 2 ** 22) return json(res, 413, { error: "Too large" });
      }
      const body = JSON.parse(raw);
      const input = body.messages ?? body.input;
      if (!Array.isArray(input)) return json(res, 400, { error: "Bad input" });
      const usage = {
        input_tokens: Math.max(1, Math.ceil(JSON.stringify(input).length / 4)),
        output_tokens: 12,
      };
      if (path === "/v1/messages/count_tokens") {
        return json(res, 200, { input_tokens: usage.input_tokens });
      }
      if (path === "/v1/responses/compact") {
        const summary = { type: "compaction", encrypted_content: "summary" };
        return json(res, 200, {
          object: "response.compaction",
          id: `cmp_${randomUUID()}`,
          created_at: Math.floor(Date.now() / 1000),
          output: [summary],
          usage,
        });
      }
      if (path === "/v1/messages") {
        return messages(res, body, turn(body), usage);
      }
      if (path === "/v1/responses") {
        return responses(res, body, turn(body), usage);
      }
      return json(res, 404, { error: "Unknown fixture endpoint" });
    } catch {
      if (res.headersSent) res.destroy();
      else json(res, 400, { error: "Invalid model request" });
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return {
    token,
    url: `http://127.0.0.1:${server.address().port}`,
    close() {
      server.close();
      server.closeAllConnections();
    },
  };
}
