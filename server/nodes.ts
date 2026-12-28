import fs from "fs";
import path from "path";
import { randomUUID } from "crypto";
import type { NodeConfig, NodeInput } from "@shared/types";

const NODES_FILE = path.resolve(import.meta.dirname, "..", "nodes.json");

// Cached broker admin tokens are kept in memory only. They are short-lived
// credentials and must not be written to nodes.json.
const nodeTokens = new Map<string, string>();

export function normalizeNodeUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("Node URL must be a valid http:// or https:// URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Node URL must use http:// or https://");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Node URL must not contain embedded credentials");
  }
  return parsed.toString().replace(/\/+$/, "");
}

export function loadNodes(): NodeConfig[] {
  try {
    const raw = fs.readFileSync(NODES_FILE, "utf-8");
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    // Never load a persisted adminToken from older nodes.json files.
    return parsed.map((node: any) => ({
      id: String(node.id),
      name: String(node.name ?? ""),
      url: String(node.url ?? ""),
      adminPassword: String(node.adminPassword ?? ""),
    }));
  } catch {
    return [];
  }
}

export function saveNodes(nodes: NodeConfig[]): void {
  // Persist only the configured fields; never write cached admin tokens.
  const persisted = nodes.map((node) => ({
    id: node.id,
    name: node.name,
    url: node.url,
    adminPassword: node.adminPassword,
  }));
  fs.writeFileSync(NODES_FILE, JSON.stringify(persisted, null, 2), {
    encoding: "utf-8",
    mode: 0o600,
  });
  try {
    fs.chmodSync(NODES_FILE, 0o600);
  } catch {
    // Best effort on filesystems without chmod support.
  }
}

export function addNode(input: NodeInput): NodeConfig {
  const nodes = loadNodes();
  const node: NodeConfig = {
    id: randomUUID(),
    name: input.name,
    url: normalizeNodeUrl(input.url),
    adminPassword: input.adminPassword,
  };
  nodes.push(node);
  saveNodes(nodes);
  return node;
}

export function updateNode(id: string, input: Partial<NodeInput>): NodeConfig | null {
  const nodes = loadNodes();
  const idx = nodes.findIndex((n) => n.id === id);
  if (idx === -1) return null;

  if (input.name !== undefined) nodes[idx].name = input.name;
  if (input.url !== undefined) {
    nodes[idx].url = normalizeNodeUrl(input.url);
    // The cached broker token belongs to the previous URL; drop it so the next
    // request authenticates against the new host with the stored password.
    clearNodeToken(id);
  }
  if (input.adminPassword !== undefined) {
    nodes[idx].adminPassword = input.adminPassword;
    clearNodeToken(id);
  }

  saveNodes(nodes);
  return nodes[idx];
}

export function removeNode(id: string): boolean {
  const nodes = loadNodes();
  const filtered = nodes.filter((n) => n.id !== id);
  if (filtered.length === nodes.length) return false;
  clearNodeToken(id);
  saveNodes(filtered);
  return true;
}

export function getNode(id: string): NodeConfig | undefined {
  return loadNodes().find((n) => n.id === id);
}

export function getNodeToken(id: string): string | undefined {
  return nodeTokens.get(id);
}

export function updateNodeToken(id: string, token: string): void {
  nodeTokens.set(id, token);
}

export function clearNodeToken(id: string): void {
  nodeTokens.delete(id);
}
