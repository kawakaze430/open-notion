import { FeatureRecords } from './FeatureRecords'

const example = `{
    "resource": "workspace",
    "relation": "view"
}`

export function OpenNotionF09ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f09/rebac/"
            title="Relationship access"
            example={example}
        />
    )
}
