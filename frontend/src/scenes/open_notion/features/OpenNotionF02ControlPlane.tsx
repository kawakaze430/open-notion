import { FeatureRecords } from './FeatureRecords'

const example = `{
    "evaluator_name": "grounding",
    "chunks": [
        {
            "text": "text",
            "supported": true
        }
    ]
}`

export function OpenNotionF02ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f02/evaluators/"
            title="Streaming evaluations"
            example={example}
        />
    )
}
