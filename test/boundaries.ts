import { connect, type ClientChannel, type Transport, type TrustedServer } from '@techsologic/secure-channel/client';
import { createChannelServer, type ChannelContext, type ChannelServer, type ServerOptions } from '@techsologic/secure-channel/server';

declare const transport: Transport;
declare const target: TrustedServer;
declare const server: ChannelServer;
declare const channel: ClientChannel;
declare const options: ServerOptions;
declare const signal: AbortSignal;

// @ts-expect-error Trust must be supplied independently of the transport.
connect({ serviceId: 'example', purpose: 'login' }, transport);
// @ts-expect-error A channel does not export session key material.
channel.sessionKey;
// @ts-expect-error A client cannot issue a server offer.
channel.start();
// @ts-expect-error A server is not a client channel.
server.exchange(new Uint8Array());
// @ts-expect-error Caller-supplied identifiers do not establish a verified context.
const context: ChannelContext = { channelId: 'external', signal };
// @ts-expect-error A server needs a replay store.
createChannelServer({ identity: options.identity, state: options.state, application: options.application });
// @ts-expect-error A failed connection has no channel.
connect(target, transport).then(result => result.value.channel);

// @ts-expect-error Continuation data is confined to the server handler.
channel.state;
