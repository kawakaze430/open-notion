import { FeatureRecords } from './FeatureRecords'

const example = `{
    "seats_requested": 1,
    "window_type": "tumbling",
    "usage_windows": [
        { "window_id": "example-001", "units": 1 }
    ]
}`

export function OpenNotionF20ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <>
            <p>
                Use a unique window ID for each usage report. Removing a report keeps the metered usage on your account.
            </p>
            <FeatureRecords
                {...props}
                endpoint="/api/v2/open_notion/f20/stripe-billing/"
                title="Billing usage"
                example={example}
            />
        </>
    )
}
