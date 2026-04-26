import { describe, expect, it } from 'vitest'
import * as Y from 'yjs'

import { KeckProvider, LEGACY_KECK_RETIRED_MESSAGE } from '../lib/rpc/keck.js'

describe('KeckProvider', () => {
	it('fails closed unless legacy keck is explicitly allowed', () => {
		const doc = new Y.Doc()

		expect(() => new KeckProvider('ws://localhost:3000/collaboration', 'workspace', doc, { connect: false })).toThrow(
			LEGACY_KECK_RETIRED_MESSAGE
		)
	})

	it('still allows explicit legacy opt-in for controlled migrations', () => {
		const doc = new Y.Doc()
		const provider = new KeckProvider('ws://localhost:3000/collaboration', 'workspace', doc, {
			connect: false,
			allowLegacyKeck: true,
		})

		expect(provider.url).toBe('ws://localhost:3000/collaboration/workspace')
		provider.destroy()
	})
})
