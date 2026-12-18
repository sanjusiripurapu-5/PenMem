import { render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';

describe('Pentest Memory Desktop UI', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/engagements')) return Response.json([]);
        if (url.includes('/diagnostics')) {
          return Response.json({
            app_version: '0.1.0',
            database_healthy: true,
            applied_migrations: ['001_initial', '002_fts5'],
            storage: { database_bytes: 4096, vault_bytes: 0 },
            engagements_count: 0,
            active_collectors: 0,
            last_import: null,
            ai: { ollama_available: false, ollama_models: [], cloud_ai_enabled: false },
          });
        }
        if (url.includes('/settings')) {
          return Response.json({
            ollama_url: 'http://127.0.0.1:11434',
            ollama_model: 'llama3.2:3b',
            cloud_ai_enabled: false,
            cloud_endpoint_url: '',
            cloud_model: 'gpt-4o-mini',
            cloud_api_key_configured: false,
            auto_redact_on_import: true,
          });
        }
        return Response.json([]);
      }),
    );
  });

  it('renders navigation rail and empty engagement dashboard state', async () => {
    render(<App />);
    expect(screen.getByText('Pentest Memory')).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Primary' })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText('No active engagement selected')).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Create First Engagement/i })).toBeInTheDocument();
  });
});
