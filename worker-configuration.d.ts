interface Env {
  MCP_BEARER_TOKEN: string;
  OAUTH_STATE: DurableObjectNamespace;
  EVENT_HUB: DurableObjectNamespace;
  FXTWITTER: Fetcher;
  REDDITAPIS: Fetcher;
  DISCORD: Fetcher;
  AZURE_BOARDS: Fetcher;
  FXTWITTER_TOKEN?: string;
  REDDITAPIS_TOKEN?: string;
  DISCORD_TOKEN?: string;
  AZURE_BOARDS_TOKEN?: string;
  AGENTMEMORY_TOKEN?: string;
}
