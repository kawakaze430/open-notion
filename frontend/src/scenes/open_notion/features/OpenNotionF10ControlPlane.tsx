import { FeatureRecords } from './FeatureRecords'

const example = `{
    "prompt": "Summarize our release",
    "max_tokens": 32
}`

export function OpenNotionF10ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f10/ai-router/"
            title="AI routing"
            example={example}
        />
    )
}
