'use client';

import { io, Socket } from 'socket.io-client';
import { useSession } from 'next-auth/react';
import { useAppStore } from '@/lib/store';
import { Session } from '@/lib/store';

class SocketManager {
  private socket: Socket | null = null;
  private listeners: Map<string, Set<Function>> = new Map();

  connect(token: string, socketUrl: string) {
    if (this.socket?.connected) return;

    this.socket = io(socketUrl, {
      auth: { token },
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionAttempts: 10,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 5000,
    });

    this.socket.on('connect', () => {
      console.log('[Socket] Connected');
      this.emit('connected', true);
    });

    this.socket.on('disconnect', (reason) => {
      console.log('[Socket] Disconnected:', reason);
      this.emit('connected', false);
    });

    this.socket.on('session:created', (session: Session) => {
      this.emit('session:created', session);
    });

    this.socket.on('session:updated', (session: Session) => {
      this.emit('session:updated', session);
    });

    this.socket.on('session:revoked', (data: { session_id: string; reason: string }) => {
      this.emit('session:revoked', data);
    });

    this.socket.on('alert:created', (alert: unknown) => {
      this.emit('alert:created', alert);
    });

    this.socket.on('threat:intel:match', (match: unknown) => {
      this.emit('threat:intel:match', match);
    });

    this.socket.on('device:registered', (device: unknown) => {
      this.emit('device:registered', device);
    });

    this.socket.on('compliance:assessment:completed', (assessment: unknown) => {
      this.emit('compliance:assessment:completed', assessment);
    });

    this.socket.on('error', (error: unknown) => {
      console.error('[Socket] Error:', error);
      this.emit('error', error);
    });
  }

  disconnect() {
    if (this.socket) {
      this.socket.disconnect();
      this.socket = null;
    }
  }

  on(event: string, callback: Function) {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, new Set());
    }
    this.listeners.get(event)!.add(callback);

    return () => this.off(event, callback);
  }

  off(event: string, callback: Function) {
    this.listeners.get(event)?.delete(callback);
  }

  private emit(event: string, data: unknown) {
    this.listeners.get(event)?.forEach((callback) => callback(data));
  }

  isConnected() {
    return this.socket?.connected ?? false;
  }
}

export const socketManager = new SocketManager();

export function useSocket() {
  const { data: session } = useSession();
  const socketUrl = process.env.NEXT_PUBLIC_SOCKET_URL || 'http://localhost:5000';

  React.useEffect(() => {
    if (session?.accessToken) {
      socketManager.connect(session.accessToken, socketUrl);
    } else {
      socketManager.disconnect();
    }

    return () => socketManager.disconnect();
  }, [session?.accessToken, socketUrl]);

  return socketManager;
}

import * as React from 'react';