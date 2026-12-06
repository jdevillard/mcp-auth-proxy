---
sidebar_position: 6
---

# MCP Client Integration

Learn how to connect various MCP clients to your authenticated MCP server.

## Supported Clients

MCP Auth Proxy has been verified to work with all major MCP clients:

| MCP Client        | Status | Notes                               |
| ----------------- | ------ | ----------------------------------- |
| Claude (Web)      | ✅     | Full compatibility                  |
| Claude (Desktop)  | ✅     | Full compatibility                  |
| Claude Code       | ✅     | Full compatibility                  |
| ChatGPT (Web)     | ✅     | Requires `search` and `fetch` tools |
| ChatGPT (Desktop) | ✅     | Requires `search` and `fetch` tools |
| GitHub Copilot    | ✅     | Full compatibility                  |
| Cursor            | ✅     | Full compatibility                  |

## Claude Integration

### Claude Desktop & Web

1. Go to Claude Settings → Connectors
2. Add custom connector
3. Enter URL: `https://{your-domain}/mcp`
4. You'll be redirected to authenticate

### Claude Code

Configure in `.mcp.json`:

```json
{
  "mcpServers": {
    "my-protected-server": {
      "url": "https://{your-domain}/mcp"
    }
  }
}
```

## ChatGPT Integration

### Prerequisites

ChatGPT requires your MCP server to implement `search` and `fetch` tools.

### Configuration

1. Go to ChatGPT Settings → Connectors
2. Create
3. Fill in the form:
   - **MCP Server URL**: `https://{your-domain}/mcp`
   - **Authentication**: OAuth
4. Complete authentication flow

## GitHub Copilot Integration

### VS Code Extension

Configure in `.vscode/mcp.json`:

```json
{
  "servers": {
    "my-protected-server": {
      "url": "https://{your-domain}/mcp",
      "type": "http"
    }
  },
  "inputs": []
}
```

## Cursor Integration

### Configuration

Configure in Cursor settings:

```json
{
  "mcpServers": {
    "my-protected-server": {
      "url": "https://{your-domain}/mcp"
    }
  }
}
```

## CLI Device Authorization

CLI clients can use the OAuth 2.0 Device Authorization Grant when they cannot expose a loopback callback. The CLI talks to the proxy's OAuth endpoints; the user completes the normal configured Google, GitHub, OIDC, or password login in a browser.

The authorization server metadata at `https://{your-domain}/.well-known/oauth-authorization-server` publishes:

- `device_authorization_endpoint`
- `token_endpoint`
- `registration_endpoint`
- `urn:ietf:params:oauth:grant-type:device_code` in `grant_types_supported`

### Dynamic client registration

Register a public native client:

```http
POST https://{your-domain}/.idp/register
Content-Type: application/json

{
  "client_name": "My CLI",
  "grant_types": [
    "urn:ietf:params:oauth:grant-type:device_code",
    "refresh_token"
  ],
  "token_endpoint_auth_method": "none"
}
```

### Authorization sequence

1. POST `client_id` and optional `scope` to the discovered `device_authorization_endpoint`.
2. Show `user_code` and open `verification_uri_complete` on the user's browser, or direct the user to `verification_uri` and ask them to enter `user_code`.
3. Poll `token_endpoint` at the returned `interval` with:

   ```http
   grant_type=urn:ietf:params:oauth:grant-type:device_code
   client_id={registered-client-id}
   device_code={returned-device-code}
   ```

4. Handle `authorization_pending`, increase the delay after `slow_down`, and stop on `access_denied` or `expired_token`.
5. Use the returned bearer access token for MCP requests and, when issued, refresh it through the existing `refresh_token` grant.
