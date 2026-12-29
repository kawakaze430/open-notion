import { FeatureRecords } from './FeatureRecords'

const example = `{
    "tool_name": "search",
    "arguments": {
        "query": "launch"
    }
}`

export function OpenNotionF12ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f12/mcp-tools/"
            title="Tool approvals"
            example={example}
        />
    )
}
