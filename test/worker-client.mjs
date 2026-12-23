import { parentPort, workerData } from 'node:worker_threads';
import { connectWorker } from '@techsologic/secure-channel/worker';

const channel = connectWorker(workerData.port);
try {
  parentPort.postMessage(await channel.exchange(workerData.request));
} finally { channel.close(); }
