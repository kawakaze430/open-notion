import { useValues } from 'kea'

import { SceneExport } from 'scenes/sceneTypes'
import { teamLogic } from 'scenes/teamLogic'

import { OpenNotionF20ControlPlane } from './features/OpenNotionF20ControlPlane'
import { OpenNotionControlPlaneShell } from './OpenNotionControlPlaneShell'

export function UsageReportsScene(): JSX.Element {
    const { currentTeamId } = useValues(teamLogic)
    return currentTeamId ? (
        <>
            <OpenNotionControlPlaneShell key={currentTeamId} projectId={currentTeamId} />
            <OpenNotionF20ControlPlane key={`billing-${currentTeamId}`} projectId={currentTeamId} />
        </>
    ) : (
        <p>Select a project to view usage reports.</p>
    )
}

export const scene: SceneExport = { component: UsageReportsScene }
