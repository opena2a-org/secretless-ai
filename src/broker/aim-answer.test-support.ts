// src/fixtures/aim-agent-answer.json was written from opena2a-org/agent-identity-management at 98168fe.
/**
 * Shared by the broker tests that stand in for an AIM server: the answer the server gives for
 * GET /api/v1/agents/:id, read from the fixture, so every stand-in sends the server's shape.
 *
 * The fixture has the members `agentResponse` writes
 * (apps/backend/internal/interfaces/http/handlers/agent_handler.go, lines 149 to 208) with the
 * JSON types of `domain.Agent` (apps/backend/internal/domain/agent.go). Every value in it is
 * made up: it is not a recording, and nothing in it was sent by a server.
 */

import * as fs from 'fs';
import * as path from 'path';

const FIXTURE = path.resolve(__dirname, '..', 'fixtures', 'aim-agent-answer.json');

/** The fixture's answer: a verified agent. Parsed afresh on each call, so a test may change it. */
export function aimAgentAnswer(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const answer = JSON.parse(fs.readFileSync(FIXTURE, 'utf-8')) as Record<string, unknown>;
  return { ...answer, ...overrides };
}

/** The fixture's answer without the named members. */
export function aimAgentAnswerWithout(...members: string[]): Record<string, unknown> {
  const answer = aimAgentAnswer();
  for (const member of members) delete answer[member];
  return answer;
}
