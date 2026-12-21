import { useActions, useValues } from 'kea'
import { useState } from 'react'

import { LemonBanner, LemonButton, LemonInput, LemonTable } from '@posthog/lemon-ui'

import { UsageView, usageViewsLogic } from './usageViewsLogic'

function ReportForm({
    projectId,
    report,
    onClose,
}: {
    projectId: number
    report: UsageView | null
    onClose: () => void
}): JSX.Element {
    const { save } = useActions(usageViewsLogic({ projectId }))
    const { loading, pending } = useValues(usageViewsLogic({ projectId }))
    const [name, setName] = useState(report?.name ?? '')
    const [feature, setFeature] = useState(report?.feature_id ?? 'control-plane')
    const validFeature = /^(control-plane|R07-F(0[1-9]|[1-7][0-9]|80))$/.test(feature)
    const disabled = loading ? 'Saving changes' : pending ? 'Retry the previous request or reload first' : null
    return (
        <form
            className="flex flex-wrap items-end gap-3 border rounded p-4"
            onSubmit={(event) => {
                event.preventDefault()
                if (!name.trim() || !validFeature || disabled) {
                    return
                }
                save({
                    method: report ? 'PATCH' : 'POST',
                    id: report?.id,
                    data: { name: name.trim(), feature_id: feature, expected_version: report?.version },
                    key: crypto.randomUUID(),
                })
            }}
        >
            <label className="flex flex-col flex-1 gap-1">
                Report name
                <LemonInput
                    aria-label="Report name"
                    value={name}
                    onChange={setName}
                    maxLength={100}
                    disabledReason={disabled}
                />
            </label>
            <label className="flex flex-col flex-1 gap-1">
                Feature ID
                <LemonInput aria-label="Feature ID" value={feature} onChange={setFeature} disabledReason={disabled} />
            </label>
            <LemonButton
                type="primary"
                htmlType="submit"
                disabledReason={
                    disabled ||
                    (!name.trim() && 'Enter a report name') ||
                    (!validFeature && 'Use control-plane or R07-F01 through R07-F80')
                }
            >
                {report ? 'Save changes' : 'Save report'}
            </LemonButton>
            <LemonButton type="secondary" onClick={onClose} disabledReason={disabled}>
                Cancel
            </LemonButton>
            <span className="w-full text-secondary">
                Use control-plane for report changes or a feature ID from R07-F01 to R07-F80.
            </span>
        </form>
    )
}

interface ReportRowsProps {
    projectId: number
    deleting: string | null
    setDeleting: (id: string | null) => void
    setEditor: (report: UsageView | undefined) => void
    locked: string | null
}

function ReportRows({ projectId, deleting, setDeleting, setEditor, locked }: ReportRowsProps): JSX.Element {
    const logic = usageViewsLogic({ projectId })
    const { page, loading } = useValues(logic)
    const { load, save } = useActions(logic)
    return (
        <>
            {(page || loading) && (
                <LemonTable<UsageView>
                    rowKey="id"
                    dataSource={page?.items ?? []}
                    loading={loading}
                    emptyState={
                        page?.can_write ? 'Create a report to track feature usage.' : 'No reports in this project.'
                    }
                    columns={[
                        { title: 'Report', dataIndex: 'name' },
                        { title: 'Feature', dataIndex: 'feature_id' },
                        { title: 'Units', dataIndex: 'units', align: 'right' },
                        {
                            title: 'Cost (USD)',
                            dataIndex: 'cost_usd_micros',
                            align: 'right',
                            render: (_, row) => formatMicros(row.cost_usd_micros),
                        },
                        {
                            title: '',
                            render: (_, row) =>
                                !page?.can_write ? null : (
                                    <div className="flex justify-end gap-1">
                                        {deleting === row.id ? (
                                            <>
                                                <LemonButton
                                                    type="secondary"
                                                    status="danger"
                                                    disabledReason={locked}
                                                    onClick={() =>
                                                        save({
                                                            method: 'DELETE',
                                                            id: row.id,
                                                            data: { expected_version: row.version },
                                                            key: crypto.randomUUID(),
                                                        })
                                                    }
                                                >
                                                    Confirm removal
                                                </LemonButton>
                                                <LemonButton disabledReason={locked} onClick={() => setDeleting(null)}>
                                                    Cancel
                                                </LemonButton>
                                            </>
                                        ) : (
                                            <>
                                                <LemonButton
                                                    disabledReason={locked}
                                                    onClick={() => {
                                                        setDeleting(null)
                                                        setEditor(row)
                                                    }}
                                                >
                                                    Edit
                                                </LemonButton>
                                                <LemonButton
                                                    status="danger"
                                                    disabledReason={locked}
                                                    onClick={() => {
                                                        setEditor(undefined)
                                                        setDeleting(row.id)
                                                    }}
                                                >
                                                    Remove
                                                </LemonButton>
                                            </>
                                        )}
                                    </div>
                                ),
                        },
                    ]}
                />
            )}
            {page?.next_cursor && (
                <LemonButton
                    type="secondary"
                    disabledReason={locked}
                    onClick={() => load(page.next_cursor ?? undefined)}
                >
                    Load more
                </LemonButton>
            )}
        </>
    )
}

function Reports({ projectId }: { projectId: number }): JSX.Element {
    const logic = usageViewsLogic({ projectId })
    const { page, loading, pending, error } = useValues(logic)
    const { load, save } = useActions(logic)
    const [editor, setEditor] = useState<UsageView | null | undefined>(undefined)
    const [deleting, setDeleting] = useState<string | null>(null)
    const locked = loading ? 'Request in progress' : pending ? 'Retry or reload first' : null

    return (
        <section className="flex flex-col gap-4" data-attr="open-notion-control-plane-shell">
            <div className="flex flex-wrap gap-2 items-center">
                <h1 className="mb-0 mr-auto">Usage reports</h1>
                <LemonButton type="secondary" onClick={() => load()} loading={loading}>
                    Reload
                </LemonButton>
                {page?.can_write && editor === undefined && (
                    <LemonButton type="primary" disabledReason={locked} onClick={() => setEditor(null)}>
                        New report
                    </LemonButton>
                )}
            </div>
            <p>
                Track all-time units and cost for a feature in this project. Removing a report keeps the usage history.
            </p>
            {error && (
                <LemonBanner type="error">
                    <div role="alert">{error}</div>
                    {pending && (
                        <LemonButton type="secondary" onClick={() => save(pending)}>
                            Retry last change
                        </LemonButton>
                    )}
                </LemonBanner>
            )}
            {page?.can_write && editor !== undefined && (
                <ReportForm
                    key={editor?.id ?? 'create'}
                    projectId={projectId}
                    report={editor}
                    onClose={() => setEditor(undefined)}
                />
            )}
            <ReportRows
                projectId={projectId}
                deleting={deleting}
                setDeleting={setDeleting}
                setEditor={setEditor}
                locked={locked}
            />
        </section>
    )
}

export function formatMicros(micros: string): string {
    const digits = micros.padStart(7, '0')
    return '$' + digits.slice(0, -6) + '.' + digits.slice(-6)
}

export function OpenNotionControlPlaneShell({ projectId }: { projectId: number }): JSX.Element {
    const { revision } = useValues(usageViewsLogic({ projectId }))
    return <Reports key={projectId + '-' + revision} projectId={projectId} />
}
