import { connect, type Transport, type TrustedServer } from '@techsologic/secure-channel/client';
import { createChannelServer, type ServerOptions } from '@techsologic/secure-channel/server';

export async function request(target: TrustedServer, wire: Transport, signal: AbortSignal) {
  const opened = await connect(target, wire, signal);
  if (!opened.ok) return opened;
  const { channel, firstReply } = opened.value;
  try {
    const request = await promptUser(firstReply, channel.closed);
    if (request === null) return { ok: false, reason: 'cancelled' } as const;
    return await channel.exchange(request, signal);
  } finally {
    channel.close();
  }
}

declare function promptUser(prompt: Uint8Array, signal: AbortSignal): Promise<Uint8Array | null>;
declare function startSignIn(channelId: string): Promise<Uint8Array>;
declare function checkAnswer(channelId: string, answer: Uint8Array): Promise<Uint8Array>;

export function service(plugins: Omit<ServerOptions, 'application'>) {
  return createChannelServer({
    ...plugins,
    application: {
      onOpen: context => startSignIn(context.channelId),
      onRequest: (context, payload) => checkAnswer(context.channelId, payload),
    },
  });
}
