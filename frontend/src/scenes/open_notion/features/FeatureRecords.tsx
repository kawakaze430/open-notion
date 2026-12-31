import { useActions, useValues } from 'kea'
import { useState } from 'react'

import { LemonBanner, LemonButton, LemonTable, LemonTextArea } from '@posthog/lemon-ui'

import { FeatureProps, FeatureRecord, featureRecordsLogic, Mutation } from './featureRecordsLogic'

export interface RecordActions {
    record: FeatureRecord
    save: (mutation: Mutation) => void
    create: (fields?: Record<string, unknown>) => void
    locked: string | null
}

export function FeatureRecords(
    props: FeatureProps & {
        title: string
        example: string
        renderActions?: (actions: RecordActions) => JSX.Element | null
    }
): JSX.Element {
    const logic = featureRecordsLogic(props)
    const { page, loading, pending, error } = useValues(logic)
    const { load, save } = useActions(logic)
    const [source, setSource] = useState(props.example)
    const [invalid, setInvalid] = useState(false)
    const [confirming, setConfirming] = useState<string | null>(null)
    const locked = loading ? 'Request in progress' : pending ? 'Retry or reload the last request first' : null

    function create(fields?: Record<string, unknown>): void {
        try {
            const data = JSON.parse(source)
            if (!data || Array.isArray(data) || typeof data !== 'object') {
                setInvalid(true)
                return
            }
            setInvalid(false)
            save({ method: 'POST', data: { ...data, ...fields }, key: crypto.randomUUID() })
        } catch {
            setInvalid(true)
        }
    }

    function change(record: FeatureRecord, remove: boolean): void {
        setConfirming(null)
        save({
            method: remove ? 'DELETE' : 'PATCH',
            id: record.id,
            key: crypto.randomUUID(),
            data: {
                expected_version: record.version,
                ...(remove ? {} : { status: record.status === 'reviewed' ? 'archived' : 'reviewed' }),
            },
        })
    }

    return (
        <section aria-label={props.title} className="flex flex-col gap-3 mt-6">
            <h2>{props.title}</h2>
            {error && (
                <LemonBanner type="error">
                    <span role="alert">{error}</span>
                    {pending && <LemonButton onClick={() => save(pending)}>Retry</LemonButton>}
                    <LemonButton onClick={() => load()}>Reload</LemonButton>
                </LemonBanner>
            )}
            {page?.can_write && (
                <>
                    <LemonTextArea
                        aria-label="Request JSON"
                        value={source}
                        onChange={(value) => {
                            setSource(value)
                            setInvalid(false)
                        }}
                    />
                    {invalid && <LemonBanner type="error">Enter a JSON object.</LemonBanner>}
                    <LemonButton type="primary" disabledReason={locked} onClick={() => create()}>
                        Create record
                    </LemonButton>
                </>
            )}
            {(page || loading) && (
                <LemonTable<FeatureRecord>
                    rowKey="id"
                    dataSource={page?.items ?? []}
                    loading={loading}
                    emptyState="No records in this project."
                    columns={[
                        { title: 'Record', dataIndex: 'id' },
                        { title: 'Version', dataIndex: 'version' },
                        { title: 'Status', dataIndex: 'status' },
                        {
                            title: 'Actions',
                            render: (_, record) =>
                                page?.can_write && (
                                    <div className="flex flex-wrap gap-1">
                                        {props.renderActions?.({ record, save, create, locked })}
                                        <LemonButton disabledReason={locked} onClick={() => change(record, false)}>
                                            {record.status === 'reviewed' ? 'Archive' : 'Mark reviewed'}
                                        </LemonButton>
                                        {confirming === record.id ? (
                                            <>
                                                <LemonButton
                                                    status="danger"
                                                    disabledReason={locked}
                                                    onClick={() => change(record, true)}
                                                >
                                                    Confirm removal
                                                </LemonButton>
                                                <LemonButton onClick={() => setConfirming(null)}>Cancel</LemonButton>
                                            </>
                                        ) : (
                                            <LemonButton
                                                disabledReason={locked}
                                                onClick={() => setConfirming(record.id)}
                                            >
                                                Remove
                                            </LemonButton>
                                        )}
                                    </div>
                                ),
                        },
                    ]}
                />
            )}
            {page?.next_cursor && (
                <LemonButton disabledReason={locked} onClick={() => load(page.next_cursor ?? undefined)}>
                    Load more
                </LemonButton>
            )}
        </section>
    )
}
