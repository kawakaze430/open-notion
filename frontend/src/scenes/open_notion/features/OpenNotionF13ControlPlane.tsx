import { FeatureRecords } from './FeatureRecords'

const example = `{
    "workflow_id": "pipeline",
    "event_type": "project.created",
    "event_source": "project",
    "event_data": {
        "id": 1
    }
}`

export function OpenNotionF13ControlPlane(props: { projectId?: number; apiKey?: string }): JSX.Element {
    return (
        <FeatureRecords
            {...props}
            endpoint="/api/v2/open_notion/f13/cloudevents-bridge/"
            title="Workflow events"
            example={example}
        />
    )
}
