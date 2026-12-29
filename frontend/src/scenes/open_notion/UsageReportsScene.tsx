import { useValues } from 'kea'

import { SceneExport } from 'scenes/sceneTypes'
import { teamLogic } from 'scenes/teamLogic'

import { ProjectUsageReports } from './ProjectUsageReports'

export function UsageReportsScene(): JSX.Element {
    const { currentTeamId } = useValues(teamLogic)
    return currentTeamId ? (
        <ProjectUsageReports key={currentTeamId} projectId={currentTeamId} />
    ) : (
        <p>Select a project to view usage reports.</p>
    )
}

export const scene: SceneExport = { component: UsageReportsScene }
