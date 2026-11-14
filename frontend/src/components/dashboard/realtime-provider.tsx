'use client';

import * as React from 'react';
import { useSocket } from '@/lib/socket';
import { useAppStore } from '@/lib/store';
import { Session } from '@/lib/store';
import { toast } from 'react-hot-toast';

export function RealtimeProvider({ children }: { children: React.ReactNode }) {
  const socket = useSocket();
  const { addSession, updateSession, removeSession, addNotification } = useAppStore();

  React.useEffect(() => {
    const unsubscribeSessionCreated = socket.on('session:created', (session: Session) => {
      addSession(session);
      addNotification({
        type: 'info',
        message: `New session: ${session.user_id} from ${session.ip_address}`,
      });
    });

    const unsubscribeSessionUpdated = socket.on('session:updated', (session: Session) => {
      updateSession(session.id, session);
    });

    const unsubscribeSessionRevoked = socket.on('session:revoked', (data: { session_id: string; reason: string }) => {
      removeSession(data.session_id);
      toast.error(`Session revoked: ${data.reason}`);
    });

    const unsubscribeAlert = socket.on('alert:created', (alert: unknown) => {
      addNotification({
        type: 'warning',
        message: `New alert: ${JSON.stringify(alert)}`,
      });
    });

    const unsubscribeThreatMatch = socket.on('threat:intel:match', (match: unknown) => {
      addNotification({
        type: 'error',
        message: `Threat intelligence match: ${JSON.stringify(match)}`,
      });
    });

    const unsubscribeDevice = socket.on('device:registered', (device: unknown) => {
      addNotification({
        type: 'info',
        message: `New device registered: ${JSON.stringify(device)}`,
      });
    });

    const unsubscribeCompliance = socket.on('compliance:assessment:completed', (assessment: unknown) => {
      addNotification({
        type: 'success',
        message: `Compliance assessment completed: ${JSON.stringify(assessment)}`,
      });
    });

    const unsubscribeError = socket.on('error', (error: unknown) => {
      console.error('Socket error:', error);
    });

    const unsubscribeConnected = socket.on('connected', (connected: boolean) => {
      if (connected) {
        addNotification({ type: 'success', message: 'Real-time connection established' });
      } else {
        addNotification({ type: 'warning', message: 'Real-time connection lost' });
      }
    });

    return () => {
      unsubscribeSessionCreated();
      unsubscribeSessionUpdated();
      unsubscribeSessionRevoked();
      unsubscribeAlert();
      unsubscribeThreatMatch();
      unsubscribeDevice();
      unsubscribeCompliance();
      unsubscribeError();
      unsubscribeConnected();
    };
  }, [socket, addSession, updateSession, removeSession, addNotification]);

  return <>{children}</>;
}