import { LemonButton } from '@posthog/lemon-ui'

import { FeatureRecords, RecordActions } from './FeatureRecords'

const example = `{
    "tool_name": "search",
    "arguments": {
        "query": "launch"
    }
}`

function ToolActions({ record, save, create, locked }: RecordActions): JSX.Element {
    const { tool_name, approval_state, binding, validated_keys } = record.payload_json
    const decide = (decision: 'approved' | 'rejected'): void => {
        save({
            method: 'PATCH',
            id: record.id,
            key: crypto.randomUUID(),
            data: { decision, expected_version: record.version },
        })
    }
    return (
        <div className="flex flex-col gap-1">
            <strong>
                {String(tool_name)} · {String(approval_state)}
            </strong>
            {Array.isArray(validated_keys) && <span>Parameters: {validated_keys.join(', ')}</span>}
            {approval_state === 'awaiting_approval' && (
                <>
                    <span className="break-all">Request fingerprint: {String(binding)}</span>
                    <LemonButton disabledReason={locked} onClick={() => decide('approved')}>
                        Approve tool
                    </LemonButton>
                    <LemonButton disabledReason={locked} onClick={() => decide('rejected')}>
                        Reject tool
                    </LemonButton>
                </>
            )}
            {approval_state === 'approved' && (
                <>
                    <span>Use the original request JSON to run this tool.</span>
                    <LemonButton disabledReason={locked} onClick={() => create({ approval_id: record.id })}>
                        Run approved tool
                    </LemonButton>
                </>
            )}
        </div>
    )
}

export function OpenNotionF12ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f12/mcp-tools/"
            title="Tool approvals"
            example={example}
            renderActions={(actions) => <ToolActions {...actions} />}
        />
    )
}
