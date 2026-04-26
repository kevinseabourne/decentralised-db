import { describe, expect, it, vi } from 'vitest'
import { Awareness } from 'y-protocols/awareness.js'
import * as Y from 'yjs'

import { JwtStore } from '../lib/instance.js'
import { BucketBackend } from '../lib/types/index.js'
import { getYProviders } from '../lib/yjs/provider.js'

describe('legacy collaboration boundary', () => {
	it('rejects keck without an explicit websocket backend', async () => {
		const doc = new Y.Doc()
		const emitState = vi.fn()
		const providers = getYProviders({
			enabled: ['keck'],
			backend: BucketBackend.IndexedDB,
		})

		await expect(
			providers.keck({
				awareness: new Awareness(doc),
				doc,
				workspace: 'keck-without-websocket-backend',
				emitState,
			})
		).rejects.toThrow('Keck provider requires an explicit ws:// or wss:// backend')
		expect(emitState).toHaveBeenCalledWith('disconnect')
	})

	it('JwtStore no longer defaults to an implicit collaboration endpoint', async () => {
		const workspace = `legacy-keck-${Date.now()}`
		const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})

		try {
			const store = new JwtStore(workspace, {
				enabled: ['keck'],
			})

			await store.synced
			expect(errorSpy).toHaveBeenCalledWith(
				expect.stringContaining(`Failed to connect to ${workspace} with keck provider`)
			)
			expect(errorSpy).toHaveBeenCalledWith(
				expect.stringContaining('Keck provider requires an explicit ws:// or wss:// backend')
			)
		} finally {
			errorSpy.mockRestore()
		}
	})
})
