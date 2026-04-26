import { atom, useAtom } from 'jotai'
import { useEffect } from 'react'

import { getWorkspace, JwtStore } from '@toeverything/jwt'

const blockClientAtom = atom<JwtStore | undefined>(undefined)

export const useClient = (workspace?: string | undefined) => {
	const [client, setClient] = useAtom(blockClientAtom)

	useEffect(() => {
		if (!client && workspace) {
			getWorkspace(workspace, {
				enabled: [],
			}).then((nextClient: JwtStore) => {
				;(window as unknown as Record<string, unknown>)['client'] = nextClient
				nextClient.registerMetadataExporter('page', { flavor: 'page' }, (content: unknown) => [
					['href', (content as Record<string, unknown>)['href'] as string],
				])
				setClient(nextClient)
			})
		}
	}, [client, setClient, workspace])

	return client
}
