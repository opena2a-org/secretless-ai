/**
 * The assistants Secretless knows files of: one row each, with where it keeps
 * its MCP server configs, its skills and its instruction files.
 *
 * MCP config discovery (mcp/discover.ts), and so protect-mcp, the wrapper's
 * checks and the start record, reads `mcpConfigs`; the `inventory` command
 * (inventory.ts) reads `skills` and `instructions`. Adding an assistant is
 * adding a row here.
 *
 * `mcp-wrapper.ts` reaches this module through discovery, so it stays a leaf.
 */

/** 'home': from the home directory. 'project': from the project directory. */
export type FileScope = 'home' | 'project';

export interface AssistantMcpConfig {
  scope: FileScope;
  /** From the directory `scope` names, with `/` between its parts. */
  path: string;
  /** The file also keeps a server map for each project under `projects` (see McpConfigLocation). */
  projectMaps?: true;
  /** A project-level config protect-mcp rewrites. Every home config is rewritten. */
  rewritten?: true;
}

export interface AssistantFiles {
  scope: FileScope;
  /** From the directory `scope` names, with `/` between its parts. */
  path: string;
  /**
   * 'file': the one file at `path`. 'tree': each file under the directory
   * `path` whose name ends in one of `suffixes`. 'skills': every file of each
   * directory under `path` that holds a SKILL.md, since a skill can run the
   * files beside it.
   */
  form: 'file' | 'tree' | 'skills';
  suffixes?: readonly string[];
  /**
   * Also looked for in the directories above the project directory: up to the
   * one that holds `.git` ('repository'), or all of them ('root').
   */
  upward?: 'repository' | 'root';
}

export interface Assistant {
  id: string;
  /** Its name as a line prints it. */
  name: string;
  mcpConfigs: readonly AssistantMcpConfig[];
  skills: readonly AssistantFiles[];
  instructions: readonly AssistantFiles[];
}

const MD = ['.md'] as const;

/** A skills directory. */
const skills = (scope: FileScope, path: string): AssistantFiles => ({ scope, path, form: 'skills' });
/** One file. */
const file = (scope: FileScope, path: string): AssistantFiles => ({ scope, path, form: 'file' });
/** The files under a directory with one of these endings. */
const tree = (scope: FileScope, path: string, suffixes: readonly string[] = MD): AssistantFiles => ({ scope, path, form: 'tree', suffixes });

export const ASSISTANTS = [
  {
    id: 'claude-desktop',
    name: 'Claude Desktop',
    // Both the macOS and the Linux path, on every platform: a miss is one
    // failed lookup, and a test can hold either.
    mcpConfigs: [
      { scope: 'home', path: 'Library/Application Support/Claude/claude_desktop_config.json' },
      { scope: 'home', path: '.config/Claude/claude_desktop_config.json' },
    ],
    // Its skills are added in the app, not read from a directory.
    skills: [],
    instructions: [],
  },
  {
    id: 'cursor',
    name: 'Cursor',
    mcpConfigs: [
      { scope: 'home', path: '.cursor/mcp.json' },
      { scope: 'project', path: '.cursor/mcp.json' },
    ],
    skills: [
      skills('home', '.cursor/skills'),
      skills('home', '.agents/skills'),
      skills('home', '.claude/skills'),
      skills('project', '.cursor/skills'),
      skills('project', '.agents/skills'),
      skills('project', '.claude/skills'),
      tree('home', '.cursor/commands'),
      tree('project', '.cursor/commands'),
    ],
    instructions: [
      tree('project', '.cursor/rules', ['.mdc', '.md']),
      file('project', '.cursorrules'),
      file('project', 'AGENTS.md'),
    ],
  },
  {
    id: 'claude-code',
    name: 'Claude Code',
    // Claude Code keeps its user-scope MCP servers at the top level of
    // ~/.claude.json and its local-scope servers under `projects`, keyed by
    // the project's path. Its two settings files are read as well.
    mcpConfigs: [
      { scope: 'home', path: '.claude.json', projectMaps: true },
      { scope: 'home', path: '.claude/settings.json' },
      { scope: 'home', path: '.claude/settings.local.json' },
      { scope: 'project', path: '.mcp.json', rewritten: true },
    ],
    skills: [
      skills('home', '.claude/skills'),
      { ...skills('project', '.claude/skills'), upward: 'repository' },
      tree('home', '.claude/commands'),
      tree('project', '.claude/commands'),
    ],
    instructions: [
      file('home', '.claude/CLAUDE.md'),
      tree('home', '.claude/rules'),
      tree('home', '.claude/agents'),
      { ...file('project', 'CLAUDE.md'), upward: 'root' },
      { ...file('project', 'CLAUDE.local.md'), upward: 'root' },
      file('project', '.claude/CLAUDE.md'),
      tree('project', '.claude/rules'),
      tree('project', '.claude/agents'),
    ],
  },
  {
    id: 'vscode',
    name: 'VS Code (GitHub Copilot)',
    mcpConfigs: [
      { scope: 'home', path: '.vscode/mcp.json' },
      { scope: 'project', path: '.vscode/mcp.json' },
    ],
    skills: [
      skills('home', '.copilot/skills'),
      skills('home', '.agents/skills'),
      skills('home', '.claude/skills'),
      skills('project', '.github/skills'),
      skills('project', '.agents/skills'),
      skills('project', '.claude/skills'),
      tree('project', '.github/prompts', ['.prompt.md']),
    ],
    instructions: [
      tree('home', '.copilot/instructions', ['.instructions.md']),
      file('project', '.github/copilot-instructions.md'),
      tree('project', '.github/instructions', ['.instructions.md']),
      tree('project', '.github/agents'),
      file('project', 'AGENTS.md'),
      file('project', 'CLAUDE.md'),
    ],
  },
  {
    id: 'windsurf',
    name: 'Windsurf',
    mcpConfigs: [
      { scope: 'home', path: '.windsurf/mcp.json' },
      { scope: 'project', path: '.windsurf/mcp.json' },
    ],
    skills: [
      skills('home', '.codeium/windsurf/skills'),
      skills('home', '.agents/skills'),
      skills('project', '.windsurf/skills'),
      skills('project', '.agents/skills'),
      tree('home', '.codeium/windsurf/global_workflows'),
      tree('project', '.windsurf/workflows'),
    ],
    instructions: [
      file('home', '.codeium/windsurf/memories/global_rules.md'),
      tree('project', '.windsurf/rules'),
      file('project', '.windsurfrules'),
      file('project', 'AGENTS.md'),
    ],
  },
  {
    id: 'cline',
    name: 'Cline',
    mcpConfigs: [],
    skills: [
      skills('home', '.cline/skills'),
      skills('project', '.cline/skills'),
      skills('project', '.clinerules/skills'),
      skills('project', '.claude/skills'),
    ],
    instructions: [
      tree('home', 'Documents/Cline/Rules', ['.md', '.txt']),
      tree('home', 'Cline/Rules', ['.md', '.txt']),
      file('project', '.clinerules'),
      tree('project', '.clinerules', ['.md', '.txt']),
      file('project', '.cursorrules'),
      file('project', '.windsurfrules'),
      file('project', 'AGENTS.md'),
    ],
  },
  // Which client writes a bare mcp.json is not established, so its entries
  // are named by the path alone.
  {
    id: 'unknown',
    name: 'Unknown',
    mcpConfigs: [{ scope: 'project', path: 'mcp.json' }],
    skills: [],
    instructions: [],
  },
] as const satisfies readonly Assistant[];

/** The id of an assistant in the table. */
export type AssistantId = (typeof ASSISTANTS)[number]['id'];

/** The table's rows, read as Assistant. */
export function assistants(): ReadonlyArray<Assistant & { id: AssistantId }> {
  return ASSISTANTS;
}
