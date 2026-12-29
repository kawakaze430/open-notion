import { FeatureRecords } from './FeatureRecords'

const example = `{
    "service_name": "agent",
    "traces": [
        {
            "trace_id": "a",
            "duration_ms": 50,
            "is_error": true
        }
    ]
}`

export function OpenNotionF11ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f11/telemetry-hooks/"
            title="Telemetry windows"
            example={example}
        />
    )
}
