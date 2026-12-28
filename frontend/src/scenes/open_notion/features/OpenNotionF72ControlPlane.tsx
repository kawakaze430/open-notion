import React, { useCallback, useEffect, useState } from 'react'

export interface F72Record {
    id: string
    tenant_id?: string
    status?: string
    version?: number
    audit_checksum?: string
    payload?: Record<string, unknown>
}

export const OpenNotionF72ControlPlane: React.FC<{ apiKey?: string }> = ({ apiKey = '' }) => {
    const [records, setRecords] = useState<F72Record[]>([])
    const [loading, setLoading] = useState<boolean>(false)
    const [error, setError] = useState<string | null>(null)
    const [payloadText, setPayloadText] = useState<string>('{}')
    const [idempotencyKey, setIdempotencyKey] = useState<string>('idem-f72-1')

    const authHeaders = useCallback((): Record<string, string> => {
        const h: Record<string, string> = { 'Content-Type': 'application/json' }
        if (apiKey.trim()) {
            h['Authorization'] = `ApiKey ${apiKey.trim()}`
        }
        return h
    }, [apiKey])

    const loadRecords = useCallback(async () => {
        setLoading(true)
        setError(null)
        try {
            const resp = await fetch('/api/v2/open_notion/f72/release-regression-scorecard/', {
                method: 'GET',
                headers: authHeaders(),
                credentials: 'include',
            })
            if (!resp.ok) {
                throw new Error(`HTTP ${resp.status}`)
            }
            const data = await resp.json()
            setRecords(Array.isArray(data?.items) ? data.items : Array.isArray(data?.results) ? data.results : [])
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to load R07-F72 records')
        } finally {
            setLoading(false)
        }
    }, [authHeaders])

    useEffect(() => {
        void loadRecords()
    }, [loadRecords])

    const handleCreate = async (e: React.FormEvent) => {
        e.preventDefault()
        setError(null)
        try {
            const body = JSON.parse(payloadText)
            const resp = await fetch('/api/v2/open_notion/f72/release-regression-scorecard/', {
                method: 'POST',
                headers: { ...authHeaders(), 'Idempotency-Key': idempotencyKey },
                credentials: 'include',
                body: JSON.stringify(body),
            })
            if (!resp.ok) {
                throw new Error(`Create failed: HTTP ${resp.status}`)
            }
            await loadRecords()
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Create failed')
        }
    }

    const handleDelete = async (id: string) => {
        setError(null)
        try {
            const resp = await fetch(`/api/v2/open_notion/f72/release-regression-scorecard/?id=${encodeURIComponent(id)}`, {
                method: 'DELETE',
                headers: authHeaders(),
                credentials: 'include',
            })
            if (!resp.ok) {
                throw new Error(`Delete failed: HTTP ${resp.status}`)
            }
            await loadRecords()
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Delete failed')
        }
    }

    return (
        <section data-attr="open-notion-f72-control-plane" style={{ padding: 16 }}>
            <h2>R07-F72: Automated Release-Version Regression Scorecard (Issue #3)</h2>
            <p>
                Endpoint: <code>/api/v2/open_notion/f72/release-regression-scorecard/</code> | Slug alias: <code>/api/v2/open_notion/automated-release-version-regression-scorecard/</code>
            </p>
            {error && (
                <div role="alert" style={{ color: '#b91c1c', marginBottom: 12 }}>
                    {error}
                </div>
            )}
            <form onSubmit={handleCreate} style={{ marginBottom: 16 }}>
                <label>
                    Idempotency-Key:
                    <input
                        value={idempotencyKey}
                        onChange={(e) => setIdempotencyKey(e.target.value)}
                        style={{ marginLeft: 8 }}
                    />
                </label>
                <div style={{ marginTop: 8 }}>
                    <textarea
                        rows={4}
                        cols={60}
                        value={payloadText}
                        onChange={(e) => setPayloadText(e.target.value)}
                    />
                </div>
                <button type="submit" disabled={loading}>
                    Create R07-F72 Record
                </button>
                <button type="button" onClick={loadRecords} disabled={loading} style={{ marginLeft: 8 }}>
                    Refresh
                </button>
            </form>
            {loading ? (
                <p>Loading R07-F72 records...</p>
            ) : records.length === 0 ? (
                <p>No R07-F72 records found.</p>
            ) : (
                <ul>
                    {records.map((rec) => (
                        <li key={rec.id}>
                            <code>{rec.id}</code> — status: {rec.status ?? 'completed'} (v{rec.version ?? 1})
                            <button
                                type="button"
                                onClick={() => handleDelete(rec.id)}
                                style={{ marginLeft: 8 }}
                            >
                                Soft Delete
                            </button>
                        </li>
                    ))}
                </ul>
            )}
        </section>
    )
}
