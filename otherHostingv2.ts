import { WebSocketServer } from 'ws';
import { DOMWindow, JSDOM } from 'jsdom';
import { randomBytes } from 'crypto';
import DOMPurify from 'dompurify';
import mongoSanitize from 'mongo-sanitize';
import http from 'http';
import https from 'https';
import bcrypt from 'bcrypt';

// TODO LIST:

// add session timeouts
// send chunks of messages not whole list.
// add confirmation messages
// add deleting messages
// add application class

type DOMPurifyInstance = ReturnType<typeof DOMPurify>;

type HttpHandler = (req: http.IncomingMessage, res: http.ServerResponse) => void;
type WsHandler = (ws: WebSocket, req: http.IncomingMessage) => void;
type Session = { userId: number; username: string; expiresAt: number };

type IncomingMsg = { type: string; route: string; [key: string]: unknown; };

type BaseMsg = { route: string; type: string };

type ChatMsg = { roomId: string; message: string; username: string; userId: number; timestamp: number };

type AuthWsMsg = BaseMsg & { route: 'global'; type: 'AuthMsg'; forType: string; token: string };
type ChatWsMsg = BaseMsg & ChatMsg & { route: 'chat'; type: 'ChatMsg'; roomId: string; message: string; username: string; userId: number; timestamp: number };
type ChatWsMsgs = BaseMsg & { route: 'chat'; type: 'ChatMsgs'; messages: ChatMsg[] };
type JoinLeaveWsMsg = BaseMsg & { route: string; type: 'JoinLeaveMsg'; roomId: string; username: string; userId: number; joining: boolean };
type RTCObjectWsMsg = BaseMsg & { route: 'rtc'; type: 'RTCObject'; roomId: string; rtcType: string; rtcObj: any; username: string; userId: number };
type ErrorWsMsg = BaseMsg & { route: string; type: 'ErrorMsg'; forType: string; reason: string };

type WsConnectionState = { sessionId: string | null; joinedChatRooms: Set<string>; joinedRtcRooms: Set<string>; };

class Application {

    private websocketService: WebsocketService;
    private connectionState = new WeakMap<WebSocket, WsConnectionState>();

    constructor() {

        this.websocketService = new WebsocketService();
        new SQLServer();

    }

    public async Start(): Promise<void> {

        await SQLServer.WaitUntilReady();

        this.websocketService
            .AddHttpHandler('/turn-creds', WebsocketService.TurnCredsHandler)
            .AddWsHandler('/ws', (websocket, httpRequest) => this.HandleConnection(websocket))
            .StartListen(Number(process.env.PORT) || 3000);

        console.log("listening on port 3000");

    }

    public Destroy(): void {

        this.websocketService.Destroy();

    }

    // chat route

    private HandleConnection(websocket: WebSocket): void {

        // Single connection state tracking both chat and rtc rooms for this one socket
        this.connectionState.set(websocket, { sessionId: null, joinedChatRooms: new Set(), joinedRtcRooms: new Set() });

        websocket.addEventListener('message', async (messageEvent: any) => {

            const rawString = messageEvent.data.toString();
            if (rawString.length > Config.WS_MAX_MESSAGE_LENGTH) return;

            if (!WebsocketService.RateLimitCheck(websocket)) return;

            const parsed = IncomingValidator.ParseIncoming(rawString);
            if (!parsed) {
                await Messages.ErrorMsg('parse', 'invalid incoming message', websocket, false);
                return;
            }

            const incomingMsg = parsed as IncomingMsg;

            switch (incomingMsg.route) {

                case 'chat':

                    await this.DispatchChat(websocket, incomingMsg);
                    break;

                case 'rtc':

                    await this.DispatchRtc(websocket, incomingMsg);
                    break;

                case 'global':

                    await this.DispatchGlobal(websocket, incomingMsg);
                    break;

                default:

                    await Messages.ErrorMsg('dispatch', `unknown route "${incomingMsg.route}"`, websocket, false);
                    break;

            }

        });

        websocket.addEventListener('close', async () => {

            await this.CleanupConnection(websocket);

        });

    }

    private async CleanupConnection(websocket: WebSocket): Promise<void> {

        const connState = this.connectionState.get(websocket);
        if (!connState || !connState.sessionId) return;

        const session = SessionStore.Validate(connState.sessionId);
        if (!session) return;

        for (const roomId of connState.joinedChatRooms) {

            const chatRoom = await ChatRoom.Init(roomId);

            if (chatRoom) {

                await chatRoom.LeaveChat(connState.sessionId, session);

            }

        }

        for (const roomId of connState.joinedRtcRooms) {

            const signalingRoom = await SignalingRoom.Init(roomId);

            if (signalingRoom) {

                await signalingRoom.LeaveRTC(connState.sessionId, session);

            }

        }

    }

    private async DispatchGlobal(websocket : WebSocket, incomingMsg: IncomingMsg) : Promise<void> {

        const connState = this.connectionState.get(websocket);
        if (!connState) return;

        switch (incomingMsg.type) {

            case 'ping':

                return;

            case 'login': {

                const validated = IncomingValidator.ValidateAuth(incomingMsg);
                if (!validated) { await Messages.ErrorMsg('login', 'bad username or password', websocket, false); return; }

                const { username, password } = validated;

                if (IncomingValidator.ValidateUsernameSize(username) === false) { await Messages.ErrorMsg('login', 'bad username or password', websocket, false); return; }
                if (IncomingValidator.ValidatePasswordSize(password) === false) { await Messages.ErrorMsg('login', 'bad username or password', websocket, false); return; }

                const token = await SQLServer.LoginUser(username, password);

                if (!token) { await Messages.ErrorMsg('login', 'bad username or password', websocket, false); return; }

                connState.sessionId = token;
                await Messages.AuthMsg('login', token, websocket, false);

                return;

            }

            case 'register': {

                const validated = IncomingValidator.ValidateAuth(incomingMsg);
                if (!validated) { await Messages.ErrorMsg('register', 'bad username or password', websocket, false); return; }

                const { username, password } = validated;

                if (IncomingValidator.ValidateUsernameSize(username) === false) { await Messages.ErrorMsg('register', 'bad username', websocket, false); return; }
                if (IncomingValidator.ValidatePasswordSize(password) === false) { await Messages.ErrorMsg('register', 'bad password', websocket, false); return; }

                const token = await SQLServer.RegisterUser(username, password);

                if (!token) { await Messages.ErrorMsg('register', 'registration failed', websocket, false); return; }

                connState.sessionId = token;
                await Messages.AuthMsg('register', token, websocket, false);

                return;

            }

            default:

                await Messages.ErrorMsg('dispatch', `unknown type "${incomingMsg.type}"`, websocket, false);
                return;

        }

    }

    private async DispatchChat(websocket: WebSocket, incomingMsg: IncomingMsg): Promise<void> {

        const connState = this.connectionState.get(websocket);
        if (!connState) return;

        switch (incomingMsg.type) {

            case 'joinChat': {

                const validated = IncomingValidator.ValidateJoinChat(incomingMsg);
                if (!validated) { await Messages.ErrorMsg('joinChat', 'bad join payload', websocket, false); return; }

                const { sessionId, roomId } = validated;
                if (!IncomingValidator.ValidateRoomId(roomId)) { await Messages.ErrorMsg('joinChat', 'bad roomId', websocket, false); return; }

                const session = SessionStore.Validate(sessionId);
                if (!session) { await Messages.ErrorMsg('joinChat', 'invalid session', websocket, false); return; }

                const chatRoom = await ChatRoom.Init(roomId);
                if (!chatRoom) { await Messages.ErrorMsg('joinChat', 'failed to init room', websocket, false); return; }

                const joined = await chatRoom.JoinChat(sessionId, session, websocket);

                if (!joined) { await Messages.ErrorMsg('joinChat', 'failed to join room', websocket, false); return; }

                connState.joinedChatRooms.add(roomId);

                return;

            }

            case 'leaveChat': {

                const validated = IncomingValidator.ValidateLeaveChat(incomingMsg);
                if (!validated) { await Messages.ErrorMsg('leaveChat', 'bad leave payload', websocket, false); return; }

                const { sessionId, roomId } = validated;

                const session = SessionStore.Validate(sessionId);
                if (!session) { await Messages.ErrorMsg('leaveChat', 'invalid session', websocket, false); return; }

                const chatRoom = await ChatRoom.Init(roomId);
                if (!chatRoom) { await Messages.ErrorMsg('leaveChat', 'failed to init room', websocket, false); return; }

                const left = await chatRoom.LeaveChat(sessionId, session);

                if (!left) { await Messages.ErrorMsg('leaveChat', 'failed to leave room', websocket, false); return; }

                connState.joinedChatRooms.delete(roomId);

                return;

            }

            case 'messageChat': {

                const validated = IncomingValidator.ValidateMessageChat(incomingMsg);
                if (!validated) { await Messages.ErrorMsg('messageChat', 'bad message payload', websocket, false); return; }

                const { sessionId, roomId, message } = validated;
                if (IncomingValidator.ValidateMessageSize(message) === false) { await Messages.ErrorMsg('messageChat', 'message bad size', websocket, false); return; }

                const session = SessionStore.Validate(sessionId);
                if (!session) { await Messages.ErrorMsg('messageChat', 'invalid session', websocket, false); return; }

                const chatRoom = await ChatRoom.Init(roomId);
                if (!chatRoom) { await Messages.ErrorMsg('messageChat', 'failed to init room', websocket, false); return; }

                const sent = await chatRoom.MessageChat(sessionId, session, message);

                if (!sent) { await Messages.ErrorMsg('messageChat', 'failed to send message', websocket, false); return; }

                return;

            }

            default:

                await Messages.ErrorMsg('dispatch', `unknown type "${incomingMsg.type}"`, websocket, false);
                return;

        }

    }

    private async DispatchRtc(websocket: WebSocket, incomingMsg: IncomingMsg): Promise<void> {

        const connState = this.connectionState.get(websocket);
        if (!connState) return;

        switch (incomingMsg.type) {

            case 'ping':

                return;

            case 'joinRTC': {

                const validated = IncomingValidator.ValidateJoinRTC(incomingMsg);
                if (!validated) { await Messages.ErrorMsg('joinRTC', 'bad rtc join payload', websocket, false); return; }

                const { sessionId, roomId, wantsHost } = validated;
                if (!IncomingValidator.ValidateRoomId(roomId)) { await Messages.ErrorMsg('joinRTC', 'bad roomId', websocket, false); return; }

                const session = SessionStore.Validate(sessionId);
                if (!session) { await Messages.ErrorMsg('joinRTC', 'invalid session', websocket, false); return; }

                const signalingRoom = await SignalingRoom.Init(roomId);
                if (!signalingRoom) { await Messages.ErrorMsg('joinRTC', 'failed to init rtc room', websocket, false); return; }

                const joined = await signalingRoom.JoinRTC(sessionId, session, websocket, wantsHost);

                if (!joined) { await Messages.ErrorMsg('joinRTC', 'failed to join rtc room', websocket, false); return; }

                connState.joinedRtcRooms.add(roomId);

                return;

            }

            case 'leaveRTC': {

                const validated = IncomingValidator.ValidateLeaveRTC(incomingMsg);
                if (!validated) { await Messages.ErrorMsg('leaveRTC', 'bad rtc leave payload', websocket, false); return; }

                const { sessionId, roomId } = validated;

                const session = SessionStore.Validate(sessionId);
                if (!session) { await Messages.ErrorMsg('leaveRTC', 'invalid session', websocket, false); return; }

                const signalingRoom = await SignalingRoom.Init(roomId);
                if (!signalingRoom) { await Messages.ErrorMsg('leaveRTC', 'failed to init rtc room', websocket, false); return; }

                const left = await signalingRoom.LeaveRTC(sessionId, session);

                if (!left) { await Messages.ErrorMsg('leaveRTC', 'failed to leave rtc room', websocket, false); return; }

                connState.joinedRtcRooms.delete(roomId);

                return;

            }

            case 'messageRTC': {

                const validated = IncomingValidator.ValidateMessageRTC(incomingMsg);
                if (!validated) { await Messages.ErrorMsg('messageRTC', 'bad rtc message payload', websocket, false); return; }

                const { sessionId, roomId, rtcType, rtcObj } = validated;

                const session = SessionStore.Validate(sessionId);
                if (!session) { await Messages.ErrorMsg('messageRTC', 'invalid session', websocket, false); return; }

                const signalingRoom = await SignalingRoom.Init(roomId);
                if (!signalingRoom) { await Messages.ErrorMsg('messageRTC', 'failed to init rtc room', websocket, false); return; }

                const sent = await signalingRoom.MessageRTC(sessionId, session, rtcType, rtcObj);

                if (!sent) { await Messages.ErrorMsg('messageRTC', 'failed to send rtc message', websocket, false); return; }

                return;

            }

            default:

                await Messages.ErrorMsg('dispatch', `unknown type "${incomingMsg.type}"`, websocket, false);
                return;

        }

    }

}

class Config {

    public static readonly PASS_MIN_LENGTH: number = 8;
    public static readonly PASS_MAX_LENGTH: number = 256;
    public static readonly USER_MIN_LENGTH: number = 3;
    public static readonly USER_MAX_LENGTH: number = 32;
    public static readonly MESS_MIN_LENGTH: number = 1;
    public static readonly MESS_MAX_LENGTH: number = 500;

    public static readonly DEBUG_MODE : boolean = true;

    public static readonly MAX_ROOM_SIZE : number = 2;
    public static readonly MAX_HOSTS : number = 1;
    public static readonly MAX_CLIENTS : number = 1;

    public static readonly SESSION_TOKEN_BYTES = 32;
    public static readonly SESSION_TTL_MS = 24 * 60 * 60 * 1000;

    public static readonly WS_RATE_LIMIT = 10; // every second
    public static readonly WS_RATE_WINDOW_MS = 1000;
    public static readonly WS_TIMEOUT_MS = 5000; // ms
    public static readonly WS_PING_INTERVAL_MS = 30_000; // ms
    public static readonly WS_MAX_MESSAGE_LENGTH = 100_000; // bytes

    public static readonly ROOM_ID_MAX_LENGTH: number = 100;

    public static readonly RTC_SIZE_MIN = 1;
    public static readonly RTC_SIZE_CONSTRAINTS: Record<string, number> = {
        'offer': 64 * 1024,
        'answer': 64 * 1024,
        'ice-candidate': 2 * 1024,
        'configuration': 4 * 1024,
    };

    public static readonly QUERYMAX: number = 5;
    public static readonly QUERYDELAY: number = 200; // ms

}

class Utils {

    private static appendError = `(RES) `

    public static GenRandString(bytesLength : number) : string {

        const randomString = randomBytes(bytesLength).toString('hex');
        return randomString

    }













    public static IsValidRTCObject(obj: unknown, rtcType: string): boolean {

        const sizeLimit = Config.RTC_SIZE_CONSTRAINTS[rtcType];
        if (sizeLimit === undefined) { console.error(`RTC ERR: unknown rtcType "${rtcType}"`); return false; }

        const serialized = JSON.stringify(obj);
        const byteLength = Buffer.byteLength(serialized, 'utf8');

        if (byteLength < Config.RTC_SIZE_MIN) { console.error(`RTC ERR: ${rtcType} payload too small`); return false; }
        if (byteLength > sizeLimit) { console.error(`RTC ERR: ${rtcType} payload exceeds max ${sizeLimit} bytes`); return false; }

        if (typeof obj !== 'object' || obj === null) { console.error(`RTC ERR: ${rtcType} payload not an object`); return false; }

        const candidate = obj as Record<string, unknown>;

        if (rtcType === 'offer' || rtcType === 'answer') {

            if (typeof candidate.type !== 'string' || typeof candidate.sdp !== 'string') {

                console.error(`RTC ERR: ${rtcType} missing type/sdp`);
                return false;

            }

            return true;

        }

        if (rtcType === 'ice-candidate') {

            if (typeof candidate.candidate !== 'string') {

                console.error(`RTC ERR: ice-candidate missing candidate`);
                return false;

            }

            return true;

        }

        if (rtcType === 'configuration') {

            if (!Array.isArray(candidate.iceServers)) {

                console.error(`RTC ERR: configuration missing iceServers`);
                return false;

            }

            return true;

        }

        console.error(`RTC ERR: unhandled rtcType "${rtcType}"`);
        return false;

    }

}

class IncomingValidator {

    public static ParseIncoming(raw: string): IncomingMsg | null {

        let parsed: unknown;

        try {

            parsed = JSON.parse(raw);

        } catch {

            console.error("PARSE ERR: invalid JSON");
            return null;

        }

        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {

            console.error("PARSE ERR: payload must be a JSON object");
            return null;

        }

        const obj = parsed as Record<string, unknown>;

        if (typeof obj.type !== 'string') {

            console.error("PARSE ERR: missing or invalid 'type' field");
            return null;

        }

        return obj as IncomingMsg;

    }

    public static ValidateJoinChat(msg: Record<string, unknown>): { sessionId: string; roomId: string } | null {

        if (typeof msg.sessionId !== 'string') { console.error("VALIDATE ERR: join missing sessionId"); return null; }
        if (typeof msg.roomId !== 'string') { console.error("VALIDATE ERR: join missing roomId"); return null; }

        return { sessionId: msg.sessionId, roomId: msg.roomId };

    }

    public static ValidateMessageChat(msg: Record<string, unknown>): { sessionId: string; roomId: string; message: string } | null {

        if (typeof msg.sessionId !== 'string') { console.error("VALIDATE ERR: msg missing sessionId"); return null; }
        if (typeof msg.roomId !== 'string') { console.error("VALIDATE ERR: msg missing roomId"); return null; }
        if (typeof msg.message !== 'string') { console.error("VALIDATE ERR: msg missing message text"); return null; }

        return { sessionId: msg.sessionId, roomId: msg.roomId, message: msg.message };

    }

    public static ValidateJoinRTC(msg: Record<string, unknown>): { sessionId: string; roomId: string; wantsHost: boolean } | null {

        if (typeof msg.sessionId !== 'string') { console.error("VALIDATE ERR: rtc join missing sessionId"); return null; }
        if (typeof msg.roomId !== 'string') { console.error("VALIDATE ERR: rtc join missing roomId"); return null; }
        if (typeof msg.wantsHost !== 'boolean') { console.error("VALIDATE ERR: rtc join missing wantsHost"); return null; }

        return { sessionId: msg.sessionId, roomId: msg.roomId, wantsHost: msg.wantsHost };

    }

    public static ValidateMessageRTC(msg: Record<string, unknown>): { sessionId: string; roomId: string; rtcType: string; rtcObj: any } | null {

        if (typeof msg.sessionId !== 'string') { console.error("VALIDATE ERR: rtc msg missing sessionId"); return null; }
        if (typeof msg.roomId !== 'string') { console.error("VALIDATE ERR: rtc msg missing roomId"); return null; }
        if (typeof msg.rtcType !== 'string') { console.error("VALIDATE ERR: rtc msg missing rtcType"); return null; }

        if (!Utils.IsValidRTCObject(msg.rtcObj, msg.rtcType)) return null;

        return { sessionId: msg.sessionId, roomId: msg.roomId, rtcType: msg.rtcType, rtcObj: msg.rtcObj };

    }

    public static ValidateRoomId(roomId: unknown): boolean {

        return typeof roomId === 'string' && roomId.length > 0 && roomId.length <= Config.ROOM_ID_MAX_LENGTH;

    }

    public static ValidateAuth(msg: Record<string, unknown>): { username: string; password: string } | null {

        if (typeof msg.username !== 'string') { console.error("VALIDATE ERR: auth missing username"); return null; }
        if (typeof msg.password !== 'string') { console.error("VALIDATE ERR: auth missing password"); return null; }

        return { username: msg.username, password: msg.password };

    }

    public static ValidateLeaveChat(msg: Record<string, unknown>): { sessionId: string; roomId: string } | null {

        if (typeof msg.sessionId !== 'string') { console.error("VALIDATE ERR: leave missing sessionId"); return null; }
        if (typeof msg.roomId !== 'string') { console.error("VALIDATE ERR: leave missing roomId"); return null; }

        return { sessionId: msg.sessionId, roomId: msg.roomId };

    }

    public static ValidateLeaveRTC(msg: Record<string, unknown>): { sessionId: string; roomId: string } | null {

        if (typeof msg.sessionId !== 'string') { console.error("VALIDATE ERR: rtc leave missing sessionId"); return null; }
        if (typeof msg.roomId !== 'string') { console.error("VALIDATE ERR: rtc leave missing roomId"); return null; }

        return { sessionId: msg.sessionId, roomId: msg.roomId };

    }

    public static ValidateUsernameSize(username: string): boolean {

        if (username.length < Config.USER_MIN_LENGTH || username.length > Config.USER_MAX_LENGTH) {

            return false;

        }

        return true

    }

    public static ValidatePasswordSize(password: string): boolean {

        if (password.length < Config.PASS_MIN_LENGTH || password.length > Config.PASS_MAX_LENGTH) {

            return false;

        }

        return true

    }

    public static ValidateMessageSize(message: string): boolean {

        if (message.length < Config.MESS_MIN_LENGTH || message.length > Config.MESS_MAX_LENGTH) {

            return false;

        }

        return true

    }

}
class WebsocketService {

    private static rateLimitMap = new WeakMap<WebSocket, number[]>();
    private static SERVER_URL: string | undefined = process.env.SERVERURL;

    private server: http.Server;
    private httpRoutes = new Map<string, HttpHandler>();
    private wsRoutes = new Map<string, { websocketServer: WebSocketServer; handler: WsHandler; sockets: Set<WebSocket> }>();
    private heartbeatIntervals: NodeJS.Timeout[] = [];

    private fallbackHttp: HttpHandler = (httpRequest, httpResponse) => {

        httpResponse.writeHead(404);
        httpResponse.end("Whoops you're not on a websocket bogo");

    };

    constructor() {

        this.server = http.createServer((httpRequest, httpResponse) => {

            const pathname = httpRequest.url ? new URL(httpRequest.url, 'http://localhost').pathname : undefined;

            const handler = (pathname && this.httpRoutes.get(pathname)) || this.fallbackHttp;
            handler(httpRequest, httpResponse);

        });

        this.server.on('upgrade', (upgradeRequest, socket, head) => {

            const pathname = new URL(upgradeRequest.url ?? '', 'http://localhost').pathname;
            const websocketRoute = this.wsRoutes.get(pathname);

            if (!websocketRoute) {

                socket.destroy();
                return;

            }

            if (WebsocketService.IsOriginAllowed(upgradeRequest.headers.origin) === false) {

                socket.destroy();
                return;

            }

            websocketRoute.websocketServer.handleUpgrade(upgradeRequest, socket, head, (websocket : any) => {

                websocket.isAlive = true;
                websocket.addEventListener('pong', () => { websocket.isAlive = true; });

                websocketRoute.sockets.add(websocket);
                websocket.addEventListener('close', () => { websocketRoute.sockets.delete(websocket); });

                websocketRoute.handler(websocket, upgradeRequest);

            });

        });

    }

    private static IsOriginAllowed(origin: string | undefined): boolean {

        return origin === undefined || origin === WebsocketService.SERVER_URL;

    }

    public static TurnCredsHandler(httpRequest: http.IncomingMessage, httpResponse: http.ServerResponse): void {

        const requestOptions = {

            hostname: 'speed.cloudflare.com',
            path: '/turn-creds',
            headers: {
                'Origin': 'https://speed.cloudflare.com',
                'Referer': 'https://speed.cloudflare.com/'
            }

        };

        https.get(requestOptions, (httpsResponse) => {

            let responseData = '';
            httpsResponse.on('data', chunk => responseData += chunk);
            httpsResponse.on('end', () => {

                httpResponse.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
                httpResponse.end(responseData);

            });

        });

    }

    public static async CheckWebsocket(socket: WebSocket): Promise<boolean> {

        if (socket === undefined) { console.error("WS ERROR: check websocket socked undefined"); return false; }
        if (socket.readyState === WebSocket.CLOSING || socket.readyState === WebSocket.CLOSED) { console.error("WS ERROR: check websocket socket closing"); return false; }

        if (socket.readyState !== WebSocket.OPEN) {

            const opened = await new Promise<boolean>((resolve) => {

                function cleanup() {

                    clearTimeout(timeOutTimer);

                    socket.removeEventListener('open', onOpen);
                    socket.removeEventListener('error', onError);

                }

                const timeOutTimer = setTimeout(() => {

                    cleanup();
                    resolve(false);

                }, Config.WS_TIMEOUT_MS);

                const onOpen = () => {

                    cleanup();
                    resolve(true);

                };
                const onError = () => {

                    cleanup();
                    resolve(false);

                };

                socket.addEventListener('open', onOpen, { once: true });
                socket.addEventListener('error', onError, { once: true });

            });

            if (!opened) { console.error("WS ERROR: socket not opened but opened"); return false; }

        }

        return true;

    }

    public static async SendWebsockets(sockets : WebSocket[] | WebSocket, stringifiedMsg : string) : Promise<boolean> {

        if (Array.isArray(sockets)) {

            await Promise.all(

                Array.from(sockets).map(async (socket) => {

                    const okSocket = await this.CheckWebsocket(socket);
                    if (okSocket) socket.send(stringifiedMsg);

                })

            );

        } else {

            const okSocket = await this.CheckWebsocket(sockets);
            if (okSocket) sockets.send(stringifiedMsg);

        }

        return true;

    }

    public static RateLimitCheck(socket: WebSocket): boolean {

        const timeNow = Date.now();
        const timestamps = this.rateLimitMap.get(socket) ?? [];

        const recent = timestamps.filter((time) => timeNow - time < Config.WS_RATE_WINDOW_MS);

        if (recent.length >= Config.WS_RATE_LIMIT) {

            this.rateLimitMap.set(socket, recent);
            console.error("WS ERROR: Rate limit reached");
            return false;

        }

        recent.push(timeNow);
        this.rateLimitMap.set(socket, recent);

        return true;

    }

    private StartHeartbeat(sockets: Set<WebSocket>, intervalMs: number): void {

        const interval = setInterval(() => {

            sockets.forEach((socket: any) => {

                if (socket.isAlive === false) {

                    socket.terminate();
                    sockets.delete(socket);
                    return;

                }

                socket.isAlive = false;
                socket.ping();

            });

        }, intervalMs);

        this.heartbeatIntervals.push(interval);

    }

    public AddHttpHandler(pathname: string, handler: HttpHandler): this {

        this.httpRoutes.set(pathname, handler);
        return this;

    }

    public AddWsHandler(pathname: string, handler: WsHandler): this {

        const sockets = new Set<WebSocket>();

        this.wsRoutes.set(pathname, { websocketServer: new WebSocketServer({ noServer: true }), handler, sockets });
        this.StartHeartbeat(sockets, Config.WS_PING_INTERVAL_MS);

        return this;

    }

    public StartListen(port: number) : this {

        this.server.listen(port);
        return this;

    }

    public Destroy(): void {

        this.heartbeatIntervals.forEach((interval) => clearInterval(interval));
        this.heartbeatIntervals = [];

        this.server.close();

    }

}

class Messages {

    // async isnt nessasary but is there for consistancy
    public static async JoinLeaveMsg(roomId : string, websockets : WebSocket[], username : string, userId: number, joining : boolean, returnMessage : boolean) : Promise<JoinLeaveWsMsg | null> {

        const joinLeaveWsMsg: JoinLeaveWsMsg = { route: 'chat', type: 'JoinLeaveMsg', roomId: roomId, username: username, userId: userId , joining: joining};

        await WebsocketService.SendWebsockets(websockets, JSON.stringify(joinLeaveWsMsg));

        if (returnMessage === true) {

            return joinLeaveWsMsg;

        }

        return null;

    }

    // same here async is not nessasary
    public static async RTCMsg(roomId: string, websockets : WebSocket[], rtcType : string, rtcObj : any, username: string, userId: number, returnMessage : boolean) : Promise<RTCObjectWsMsg | null> {

        const rtcWsMsg: RTCObjectWsMsg = { route: 'rtc', type: 'RTCObject', roomId: roomId, rtcType : rtcType, rtcObj : rtcObj, username : username, userId : userId}

        await WebsocketService.SendWebsockets(websockets, JSON.stringify(rtcWsMsg))

        if (returnMessage === true) {

            return rtcWsMsg;

        }

        return null;

    }

    // same here async is not nessasary
    public static async AuthMsg(forType: string, token: string, ws: WebSocket, returnMessage : boolean) : Promise<AuthWsMsg | null> {

        const authWsMsg: AuthWsMsg = { route: 'global', type: 'AuthMsg', forType: forType, token: token };

        await WebsocketService.SendWebsockets(ws, JSON.stringify(authWsMsg));

        if (returnMessage === true) {

            return authWsMsg;

        }

        return null;

    }

    public static async GiveMessagesMsg(roomId: string, messages : ChatMsg[], websocket : WebSocket, returnMessage : boolean) : Promise<ChatWsMsgs | null> {

        const chatsMessage: ChatWsMsgs = { route: 'chat', type: 'ChatMsgs', messages: messages };

        await WebsocketService.SendWebsockets(websocket, JSON.stringify(chatsMessage))

        if (returnMessage === true) {

            return chatsMessage;

        }

        return null;

    }

    public static async MessageMsg(roomID: string, websockets : WebSocket[], message : string, username : string, userId : number, returnMessage : boolean) : Promise<ChatWsMsg | null> {

        const timestamp = Math.floor(Date.now() / 1000); // in seconds
        const messageObj : ChatWsMsg = { route: 'chat', type: 'ChatMsg', roomId: roomID, message: message, username: username, userId: userId, timestamp: timestamp };
        const saved = await SQLServer.SaveMessage(messageObj);
        if (!saved) return null;

        await WebsocketService.SendWebsockets(websockets, JSON.stringify(messageObj));

        if (returnMessage === true) {

            return messageObj;

        }

        return null;

    }

    public static async ErrorMsg(forType: string, reason: string, ws: WebSocket, returnMessage : boolean) : Promise<ErrorWsMsg | null> {

        const errorWsMsg: ErrorWsMsg = { route: 'global', type: 'ErrorMsg', forType: forType, reason: reason };

        await WebsocketService.SendWebsockets(ws, JSON.stringify(errorWsMsg));

        if (returnMessage === true) {

            return errorWsMsg;

        }

        return null;

    }

}

class SessionStore {

    private static sessions = new Map<string, Session>();
    private static userTokens = new Map<number, string>();

    public static Create(userId: number, username: string): string {

        const existingToken = this.userTokens.get(userId);
        if (existingToken) {

            this.sessions.delete(existingToken);

        }

        const token = Utils.GenRandString(Config.SESSION_TOKEN_BYTES);
        this.sessions.set(token, { userId, username, expiresAt: Date.now() + Config.SESSION_TTL_MS });
        this.userTokens.set(userId, token);

        return token;

    }

    public static Validate(token: string | undefined): Session | null {

        if (!token) { console.error("SESSION: no token provided"); return null; }

        const session = this.sessions.get(token);
        if (!session) { console.error("SESSION: invalid token"); return null; }

        if (Date.now() > session.expiresAt) {

            this.sessions.delete(token);
            this.userTokens.delete(session.userId);
            console.error("SESSION: expired");
            return null;

        }

        return session;

    }

    public static Revoke(token: string): boolean {

        const session = this.sessions.get(token);
        const existed = this.sessions.delete(token);

        if (session) this.userTokens.delete(session.userId);

        if (!existed) { console.error("SESSION: token not found"); return false; }

        return true;

    }

}

class SQLServer {

    private static SQLURL: string | undefined = process.env.SQLURL;
    private static SQLTOKEN: string | undefined = process.env.SQLTOKEN;
    private static SQLEXTRAS: string = '/v2/pipeline';

    private static HASH_COUNT = 12; // match with dummy hash
    private static DUMMY_HASH = "$2a$12$uhm85cq9eC4wfsgAnOwnZOzj9frmq8c1Q/2RgdwHn3vDyVDHtJi4K";

    private static DOMPurifyWindow: DOMWindow;
    private static DOMPurify: DOMPurifyInstance;
    private static isReady: Promise<void>;

    constructor() {

        SQLServer.DOMPurifyWindow = new JSDOM('').window;
        SQLServer.DOMPurify = DOMPurify(SQLServer.DOMPurifyWindow);

        SQLServer.isReady = (async () => {

            await SQLServer.Query('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL)', undefined)
            await SQLServer.Query('CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, userId INTEGER NOT NULL, username TEXT NOT NULL, message TEXT NOT NULL, roomId TEXT NOT NULL, timestamp INTEGER NOT NULL, FOREIGN KEY (userId) REFERENCES users(id))', undefined)
            await SQLServer.Query('CREATE INDEX IF NOT EXISTS idx_roomId ON messages (roomId)', undefined)

        })().catch((reason: any) => {

            console.error(reason);

        });

    }

    private static async Query(sql: string, args: Array<any> | undefined): Promise<any | null> {

        if (args == undefined) args = [];

        let res : Response | undefined = undefined;

        for (let i = 0; i < Config.QUERYMAX; i++) {

            try {

                res = await fetch(`https://${this.SQLURL}${this.SQLEXTRAS}`, {

                    method: 'POST',
                    headers: {

                        'Authorization': `Bearer ${this.SQLTOKEN}`,
                        'Content-Type': 'application/json'

                    },

                    body: JSON.stringify({

                        requests: [{ type: 'execute', stmt: { sql, args } }]

                    })

                });

                if (res.ok) {

                    break;

                }

                if ((res.status >= 400 && res.status < 500) && res.status !== 429) {

                    break;

                }

            } catch(error) {

                console.warn(`SQL Query: Error Attempt ${i + 1} failed: `, error);

            }

            await new Promise<void>(resolve => setTimeout(resolve, Config.QUERYDELAY));

        }

        if (!res) { console.error("SQL ERROR: no response after retries"); return null; }
        if (!res.ok) { console.error(`SQL ERROR: request failed with status ${res.status}`); return null; }

        const data = await res.json();
        const result = data?.results?.[0]?.response?.result;

        if (!result) { console.error("SQL ERROR: malformed response shape"); return null; }

        return result;

    }

    public static SanitizeString(input: unknown): string {

        let clean = typeof input === 'string' ? input : String(input || '');
        clean = mongoSanitize(clean);
        clean = this.DOMPurify.sanitize(clean, { ALLOWED_TAGS: [], ALLOWED_ATTR: []});

        const lowerCheck = clean.toLowerCase().trim();
        if (lowerCheck === '__proto__' || lowerCheck === 'constructor' || lowerCheck === 'prototype') {

            return 'actual_cornball';

        }

        return clean.trim();

    }

    public static async LoginUser(username: string, password: string): Promise<string | null> {

        const sanitizedUser = this.SanitizeString(username);

        if (IncomingValidator.ValidateUsernameSize(sanitizedUser) === false) { console.error("LOGIN: bad username or password"); return null; }
        if (IncomingValidator.ValidatePasswordSize(password) === false) { console.error("LOGIN: bad username or password"); return null; }

        const result = await this.Query('SELECT * FROM users WHERE username = ?', [sanitizedUser]);
        if (!result) return null;
        const user = result.rows[0];

        const passwordMatches = await bcrypt.compare(password, user ? user.password : this.DUMMY_HASH);

        if (!user || !passwordMatches) { console.error("LOGIN: bad username or password"); return null; }

        return SessionStore.Create(user.id, user.username);

    }

    public static async RegisterUser(username: string, password : string): Promise<string | null> {

        const sanitizedUser = this.SanitizeString(username);

        if (IncomingValidator.ValidateUsernameSize(sanitizedUser) === false) { console.error("LOGIN: bad username or password"); return null; }
        if (IncomingValidator.ValidatePasswordSize(password) === false) { console.error("LOGIN: bad username or password"); return null; }

        const result = await(this.Query('SELECT * FROM users WHERE username = ?', [sanitizedUser]))
        if (!result) return null;
        const exists = result.rows[0];

        if (exists) { console.error("REGISTER: username taken"); return null; }

        const hash = await bcrypt.hash(password, this.HASH_COUNT)

        const insertResult = await(this.Query('INSERT INTO users (username, password) VALUES (?, ?)', [sanitizedUser, hash]));
        if (!insertResult) { console.error("REGISTER: username taken"); return null; }

        const secResult = await(this.Query('SELECT * FROM users WHERE username = ?', [sanitizedUser]))
        if (!secResult) return null;
        const user = secResult.rows[0];

        if (!user) { console.error("REGISTER: registration failed, try again"); return null; }

        return SessionStore.Create(user.id, user.username);

    }

    public static async GetChats(roomId : string) : Promise<ChatMsg[] | null> {

        const sanitizedRoomId = this.SanitizeString(roomId);

        const result = await this.Query('SELECT userId, username, message, roomId, timestamp FROM messages WHERE roomId = ? ORDER BY timestamp ASC', [sanitizedRoomId]);
        if (!result) return null;

        const rows : Array<any> = result.rows || [];

        const chatMsgs : ChatMsg[] = rows.map((row : Array<any>) : ChatMsg => ({

            userId: row[0],
            username: row[1],
            message: row[2],
            roomId: row[3],
            timestamp: row[4]

        }));

        return chatMsgs;

    }

    public static async SaveMessage(msg: ChatWsMsg) : Promise<boolean> {

        const sanitizedRoom = this.SanitizeString(msg.roomId);
        const sanitizedUser = this.SanitizeString(msg.username);
        const sanitizedMess = this.SanitizeString(msg.message);

        if (IncomingValidator.ValidateMessageSize(sanitizedMess) === false) { console.error("SAVE MESSAGE: Message was too big"); return false; }

        const result = await(this.Query('INSERT INTO messages (roomId, userId, username, message, timestamp) VALUES (?, ?, ?, ?, ?)', [sanitizedRoom, msg.userId, sanitizedUser, sanitizedMess, msg.timestamp]));
        if (!result) return false;

        return true;

    }

    public static async ClearMessages(roomId : string) : Promise<boolean> {

        const sanitizedRoom = this.SanitizeString(roomId);

        const result = await(this.Query('DELETE FROM messages WHERE roomId = ?', [sanitizedRoom]))
        if (!result) return false;

        return true;

    }

    public static async WaitUntilReady(): Promise<void> {

        return this.isReady;

    }

}

abstract class Room {

    protected clients = new Map<string, WebSocket>();
    protected roomId: string;
    protected emptyTimer: NodeJS.Timeout | null = null;
    protected static EMPTY_GRACE_MS = 30_000;

    protected constructor(roomID: string) {

        this.roomId = roomID;

    }

    protected IsClient(sessionId: string) : boolean {

        if (this.clients.get(sessionId)) {

            return true;

        } else {

            return false;

        }

    }

    protected AddClient(sessionId: string, ws: WebSocket): boolean {

        if (this.IsClient(sessionId)) {
            console.error("ROOM ERR: Client already exists");
            return false;
        }

        this.clients.set(sessionId, ws);

        this.ClearEmptyTimer();

        return true;
    }

    protected RemoveClient(sessionId : string): boolean {

        const deleted = this.clients.delete(sessionId);
        if (deleted === false) { console.error("ROOM ERR: Client doesnt exist anymore"); return false; }

        if (this.clients.size === 0) {

            this.ScheduleDestroy();

        }

        return true;

    }

        protected ScheduleDestroy(): void {

            const graceMs = (this.constructor as typeof Room).EMPTY_GRACE_MS;

            this.emptyTimer = setTimeout(() => {

                if (this.clients.size === 0) {

                    this.Destroy();

                }

            }, graceMs);

        }

    protected ClearEmptyTimer() {

        if (this.emptyTimer) {

            clearTimeout(this.emptyTimer);
            this.emptyTimer = null;

        }

    }

    protected abstract Destroy(): void;

}

class SignalingRoom extends Room {

    private static signalingRooms = new Map<string, SignalingRoom>();
    protected static EMPTY_GRACE_MS = 60_000;

    private hostSessions = new Set<string>();
    private clientSessions = new Set<string>();

    protected constructor(roomId : string) {

        super(roomId);

    }

    public static async Init(roomID: string): Promise<SignalingRoom | null> {

        let room = SignalingRoom.signalingRooms.get(roomID);

        if (!room) {

            room = new SignalingRoom(roomID);
            SignalingRoom.signalingRooms.set(roomID, room);

        }

        return room;

    }

    public IsHost(sessionId : string): boolean {

        return this.hostSessions.has(sessionId);

    }

    public IsRegisteredClient(sessionId : string): boolean {

        return this.clientSessions.has(sessionId);

    }

    public async MessageRTC(sessionId : string, sessionInfo: Session, verifiedRTCType : string, verifiedRTCObj : any) : Promise<boolean> {

        if (!this.IsHost(sessionId) && !this.IsRegisteredClient(sessionId)) {

            console.error("RTC ERR: not a member of this room");
            return false;

        }

        Messages.RTCMsg(this.roomId, Array.from(this.clients.values()), verifiedRTCType, verifiedRTCObj, sessionInfo.username, sessionInfo.userId, false);

        return true;

    }

    public async JoinRTC(sessionId : string, sessionInfo: Session, ws: WebSocket, wantsHost : boolean) : Promise<boolean> {

        if (this.IsHost(sessionId) || this.IsRegisteredClient(sessionId)) { console.error("RTC ERR: session already joined"); return false; }

        if (wantsHost && this.hostSessions.size >= Config.MAX_HOSTS) { console.error("RTC ERR: host slots full"); return false; }
        if (!wantsHost && this.clientSessions.size >= Config.MAX_CLIENTS) { console.error("RTC ERR: client slots full"); return false; }

        const joinClient = super.AddClient(sessionId, ws); if (joinClient === false) return false;

        if (wantsHost) { this.hostSessions.add(sessionId); } else { this.clientSessions.add(sessionId); }

        Messages.JoinLeaveMsg(this.roomId, Array.from(this.clients.values()), sessionInfo.username, sessionInfo.userId, true, false);

        return true;

    }

    public async LeaveRTC(sessionId: string, sessionInfo: Session) : Promise<boolean> {

        const isHost = this.IsHost(sessionId);
        const isClient = this.IsRegisteredClient(sessionId);

        if (!isHost && !isClient) { console.error("RTC ERR: session not in this room"); return false; }

        const leaveClient = super.RemoveClient(sessionId); if (leaveClient === false) return false;

        if (isHost) { this.hostSessions.delete(sessionId); } else { this.clientSessions.delete(sessionId); }

        Messages.JoinLeaveMsg(this.roomId, Array.from(this.clients.values()), sessionInfo.username, sessionInfo.userId, false, false);

        return true;

    }

    protected Destroy(): void {

        this.ClearEmptyTimer();
        SignalingRoom.signalingRooms.delete(this.roomId);

    }

}

class ChatRoom extends Room {

    private static chatRooms = new Map<string, ChatRoom>();
    protected static EMPTY_GRACE_MS = 30_000;

    private chatList : ChatMsg[];

    protected constructor(roomId: string, chatMsgs : ChatMsg[]) {

        super(roomId);
        this.chatList = chatMsgs;

    }

    public static async Init(roomID: string): Promise<ChatRoom | null> {

        const getChat = await SQLServer.GetChats(roomID);
        if (!getChat) return null;

        let room = ChatRoom.chatRooms.get(roomID);

        if (!room) {

            room = new ChatRoom(roomID, getChat);
            ChatRoom.chatRooms.set(roomID, room);

        }

        return room;

    }

    public async JoinChat(sessionId: string, sessionInfo: Session, ws: WebSocket): Promise<boolean> {

        const joinClient = super.AddClient(sessionId, ws); if (joinClient === false) return false;

        Messages.JoinLeaveMsg(this.roomId, Array.from(this.clients.values()), sessionInfo.username, sessionInfo.userId, true, false)
        Messages.GiveMessagesMsg(this.roomId, this.chatList, ws, false);

        return true;

    }

    public async LeaveChat(sessionId: string, sessionInfo: Session): Promise<boolean> {

        const leaveClient = super.RemoveClient(sessionId); if (leaveClient === false) return false;
        Messages.JoinLeaveMsg(this.roomId, Array.from(this.clients.values()), sessionInfo.username, sessionInfo.userId, false, false)

        return true;

    }

    public async MessageChat(sessionId : string, sessionInfo: Session, message : string) : Promise<boolean> {

        if (this.IsClient(sessionId) === false) {

            console.error("CHAT ERR: not a member of this room");
            return false;

        }

        const messageMsg = await Messages.MessageMsg(this.roomId, Array.from(this.clients.values()), message, sessionInfo.username, sessionInfo.userId, true);

        if (!messageMsg) {

            return false;

        }

        this.chatList.push(messageMsg);

        return true;

    }

    protected Destroy(): void {

        this.ClearEmptyTimer();
        ChatRoom.chatRooms.delete(this.roomId);

    }

}

const application = new Application();
application.Start().catch(console.error);