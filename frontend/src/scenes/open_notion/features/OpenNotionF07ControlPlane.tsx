import { FeatureRecords } from './FeatureRecords'

const example = `{
    "source_stream": "api",
    "records": [
        {
            "data": "a@example.org"
        }
    ]
}`

export function OpenNotionF07ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f07/pii-scrubbing/"
            title="Redacted deliveries"
            example={example}
        />
    )
}
