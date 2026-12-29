import { FeatureRecords } from './FeatureRecords'

const example = `{
    "trace_name": "agent",
    "spans": [
        {
            "span_id": "root"
        },
        {
            "span_id": "tool",
            "parent_span_id": "root"
        }
    ]
}`

export function OpenNotionF01ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f01/traces/"
            title="Trace explorer"
            example={example}
        />
    )
}
