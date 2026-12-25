/**
 * `lookUpScope`: the lookup an access decision is made on.
 *
 * `scope discover` reads a refused IAM step as "no permissions from that step".
 * An access check fed that list would pass because it could not see, so here
 * every such step is a failed lookup, and never a shorter list.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AWSScopeProvider, lookUpScope } from './index';
import { unreadablePolicy } from './aws';

// Shaped like an access key ID so the provider is detected; made at run time.
const KEY_ID = ['AK', 'IA', 'LOOKUPKEY0000001'].join('');
const USER_ARN = 'arn:aws:iam::111122223333:user/someone';

type Answer = { status: number; xml: string };
let answers: Record<string, Answer>;
const fetchMock = vi.fn(async (_url: string, init: { body: string }) => {
  const { status, xml } = answers[/Action=([A-Za-z]+)/.exec(init.body)?.[1] ?? ''];
  return { ok: status === 200, status, text: async () => xml };
});

function documentXml(document: string): string {
  return `<Document>${encodeURIComponent(document)}</Document><IsDefaultVersion>true</IsDefaultVersion>`;
}

function allow(statement: Record<string, unknown>): string {
  return JSON.stringify({ Statement: [{ Effect: 'Allow', Resource: '*', ...statement }] });
}

beforeEach(() => {
  answers = {
    GetCallerIdentity: { status: 200, xml: `<Account>111122223333</Account><Arn>${USER_ARN}</Arn>` },
    GetUser: { status: 200, xml: '<UserName>someone</UserName>' },
    ListAttachedUserPolicies: { status: 200, xml: '<PolicyArn>arn:aws:iam::111122223333:policy/p</PolicyArn>' },
    GetPolicy: { status: 200, xml: '<DefaultVersionId>v1</DefaultVersionId>' },
    GetPolicyVersion: { status: 200, xml: documentXml(allow({ Action: ['s3:GetObject', 'ec2:*Tags'] })) },
  };
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
  vi.stubEnv('AWS_ACCESS_KEY_ID', undefined);
  vi.stubEnv('AWS_SESSION_TOKEN', undefined);
  vi.stubEnv('AWS_SECRET_ACCESS_KEY', 'not-a-real-secret');
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe('lookUpScope', () => {
  it('gives the provider and the permissions when every step answers', async () => {
    expect(await lookUpScope(KEY_ID)).toEqual({ ok: true, provider: 'aws', permissions: ['s3:GetObject'] });
  });

  it('takes a user with no attached policy as a complete, empty list', async () => {
    answers.ListAttachedUserPolicies.xml = '';
    expect(await lookUpScope(KEY_ID)).toEqual({ ok: true, provider: 'aws', permissions: [] });
  });

  const PARTIAL: Array<[string, string, Answer]> = [
    ['the policy list is refused', 'ListAttachedUserPolicies', { status: 403, xml: '' }],
    ['a policy is refused', 'GetPolicy', { status: 403, xml: '' }],
    ['a policy document is refused', 'GetPolicyVersion', { status: 403, xml: '' }],
    ['the policy list is cut short', 'ListAttachedUserPolicies', { status: 200, xml: '<IsTruncated>true</IsTruncated>' }],
    ['a policy document is empty', 'GetPolicyVersion', { status: 200, xml: documentXml('') }],
  ];

  it.each(PARTIAL)('fails when %s', async (_label, action, answer) => {
    answers[action] = answer;
    expect(await lookUpScope(KEY_ID)).toEqual({ ok: false, cause: 'failed' });
  });

  it.each(PARTIAL)('CONTROL: scope discover still reports what it could read when %s', async (_label, action, answer) => {
    answers[action] = answer;
    expect(await new AWSScopeProvider(KEY_ID).discover()).toEqual([]);
  });

  it('fails for a key that belongs to a role', async () => {
    answers.GetCallerIdentity.xml = '<Account>1</Account><Arn>arn:aws:sts::111122223333:assumed-role/r/s</Arn>';
    answers.GetUser = { status: 200, xml: '' };
    expect(await lookUpScope(KEY_ID)).toEqual({ ok: false, cause: 'failed' });
  });

  it('fails, with no request, when the environment holds another key', async () => {
    vi.stubEnv('AWS_ACCESS_KEY_ID', ['AK', 'IA', 'ANOTHERKEY000002'].join(''));
    expect(await lookUpScope(KEY_ID)).toEqual({ ok: false, cause: 'failed' });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('stops at the time limit and aborts the request', async () => {
    let signal: AbortSignal | undefined;
    vi.stubGlobal('fetch', (_url: string, init: { signal: AbortSignal }) => {
      signal = init.signal;
      return new Promise(() => {});
    });
    expect(await lookUpScope(KEY_ID, { timeoutMs: 20 })).toEqual({ ok: false, cause: 'timed-out' });
    expect(signal?.aborted).toBe(true);
  });
});

describe('unreadablePolicy', () => {
  it.each([
    ['an exact action', { Action: 's3:GetObject' }],
    ['a trailing wildcard', { Action: ['s3:Get*', 'bedrock:*'] }],
    ['every action', { Action: '*' }],
    ['a wildcard elsewhere that reaches no permission looked for', { Action: 'ec2:*Tags' }],
  ])('reads %s', (_label, statement) => {
    expect(unreadablePolicy(allow(statement))).toBeNull();
  });

  it('reads past a Deny statement', () => {
    expect(unreadablePolicy(JSON.stringify({ Statement: [{ Effect: 'Deny', NotAction: 's3:*' }] }))).toBeNull();
  });

  // Each grants a permission that the extraction leaves out.
  it.each([
    ['NotAction', allow({ NotAction: 'iam:*' })],
    ['a wildcard inside the name', allow({ Action: 's3:*Object' })],
    ['a single-character wildcard', allow({ Action: 's3:GetObjec?' })],
    ['another letter case', allow({ Action: 'S3:getobject' })],
    ['a statement outside a list', JSON.stringify({ Statement: { Effect: 'Allow', Action: '*' } })],
    ['no document', ''],
  ])('refuses %s', (_label, document) => {
    expect(unreadablePolicy(document)).not.toBeNull();
  });
});
