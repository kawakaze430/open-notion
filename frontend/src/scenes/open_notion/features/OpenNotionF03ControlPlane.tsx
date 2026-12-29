import { FeatureRecords } from './FeatureRecords'

const example = `{
    "period": "2026-01",
    "deltas": [
        {
            "node_id": "x",
            "provider": "model",
            "event_id": "one",
            "lamport_clock": 1,
            "tokens": 4
        }
    ],
    "revenue_usd_micros": 100
}`

export function OpenNotionF03ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f03/finops/"
            title="Provider spend"
            example={example}
        />
    )
}
