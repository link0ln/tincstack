/*
 * tincstack for Android
 * Copyright (C) 2017-2023 Euxane P. TRAN-GIRARD
 * Copyright (C) 2026 tincstack contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package org.pacien.tincapp.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LocalServerSocket
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import java8.util.concurrent.CompletableFuture
import java.net.Inet4Address
import org.pacien.tincapp.BuildConfig
import org.pacien.tincapp.R
import org.pacien.tincapp.activities.main.MainActivity
import org.pacien.tincapp.commands.Executor
import org.pacien.tincapp.commands.Tinc
import org.pacien.tincapp.commands.Tincd
import org.pacien.tincapp.context.App
import org.pacien.tincapp.utils.lastLines
import org.pacien.tincapp.context.AppPaths
import org.pacien.tincapp.data.AnnouncedRoutes
import org.pacien.tincapp.data.CidrAddress
import org.pacien.tincapp.data.PeerStatus
import org.pacien.tincapp.data.TincYaml
import org.pacien.tincapp.data.VpnInterfaceConfiguration
import org.pacien.tincapp.diagnostics.DiagManager
import org.pacien.tincapp.extensions.Java.applyIgnoringException
import org.pacien.tincapp.extensions.Java.defaultMessage
import org.pacien.tincapp.extensions.VpnServiceBuilder.applyCfg
import org.pacien.tincapp.intent.Actions
import org.pacien.tincapp.service.SessionStateMachine.Action
import org.pacien.tincapp.service.SessionStateMachine.DaemonRun
import org.pacien.tincapp.service.SessionStateMachine.Event
import org.pacien.tincapp.service.SessionStateMachine.State
import org.pacien.tincapp.service.SessionStateMachine.TearDownReason
import org.pacien.tincapp.utils.PendingIntentUtils
import org.slf4j.LoggerFactory
import java.security.AccessControlException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * The VPN session.
 *
 * The service owns the tun fd for the whole session and runs in the foreground
 * while connected (notification with a Disconnect action). tincd receives a
 * duplicate of the fd over an abstract Unix socket (SCM_RIGHTS, see
 * core/tincd/src/fd_device.c) at every launch; the service never closes its
 * own copy before the session ends. That is what lets `DisconnectOnScreenOff`
 * stop tincd while the screen is locked and relaunch it on unlock without the
 * VPN ever going down (see [SessionStateMachine]).
 *
 * All session work (establish, daemon start/stop, tear-down) runs on one
 * worker thread, in the order it was asked for.
 *
 * The routes other nodes announce go into the interface on their own
 * ([AnnouncedRoutes], no setting): a watcher polls the daemon and, when the set
 * changes, the interface is established again and tincd relaunched on it. The
 * last set is kept per network and used at the next connect, so a known exit
 * carries the traffic from the first packet instead of after the first poll.
 *
 * @author euxane
 */
class TincVpnService : VpnService() {
  private val log by lazy { LoggerFactory.getLogger(this.javaClass)!! }
  private val connectivityChangeReceiver = ConnectivityChangeReceiver

  override fun onCreate() {
    super.onCreate()
    instance = this
  }

  override fun onDestroy() {
    // stopSelf after a tear-down lands here with no session; anything else (the
    // system stopping us) ends whatever session is left, without resurrection.
    if (state !is State.Idle) {
      log.warn("Service destroyed with a live session ({}): ending it.", state)
      setState(State.Idle)
      val tearDown = worker.submit {
        endSession(null, TearDownReason.REVOKED, stopService = false, anySession = true)
      }
      try {
        tearDown.get(300L, TimeUnit.MILLISECONDS)
      } catch (_: Exception) {
        // Tear-down continues asynchronously on worker without blocking the UI thread into an ANR
      }
    }
    if (instance === this) instance = null
    super.onDestroy()
  }

  override fun onRevoke() {
    // another VPN app took over, or the consent was withdrawn: final
    log.info("VPN revoked.")
    dispatch(Event.Revoked)
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    log.info("Intent received: {}", intent.toString())

    when {
      intent == null -> Unit
      intent.action == Actions.ACTION_CONNECT && intent.scheme == Actions.TINC_SCHEME -> {
        val netName = intent.data?.schemeSpecificPart
        if (!netName.isNullOrBlank()) {
          worker.submit { startVpn(netName) }
        } else {
          log.warn("Ignoring CONNECT intent with missing network URI: {}", intent)
        }
      }

      intent.action == Actions.ACTION_DISCONNECT ->
        dispatch(Event.UserDisconnect)

      intent.action == Actions.ACTION_SYSTEM_CONNECT ->
        worker.submit { restorePreviousConnection() }

      else ->
        log.warn("Ignoring unknown intent action: {}", intent.action)
    }

    return Service.START_NOT_STICKY
  }

  private fun restorePreviousConnection() {
    val netName = getCurrentNetName()
    if (netName == null) {
      log.info("No connection to restore.")
      return
    }

    log.info("Restoring previous connection to \"$netName\".")
    startVpn(netName)
  }

  // ---- session start (worker thread) ---------------------------------------

  private fun startVpn(netName: String) {
    if (netName.isBlank()) return fail(null, getString(R.string.error_no_config_format, "?"))
    VpnStatus.set(ConnectionState.Connecting(netName))

    log.info("Starting tinc daemon for network \"$netName\".")
    if (state !is State.Idle || tunFd != null || getCurrentNetName() != null) {
      setState(State.Idle)
      endSession(null, TearDownReason.USER, stopService = false, anySession = true, keepStatus = true)
    }

    // The one config file. A network directory is only ever created by a
    // successful join (commands/Join.kt), so a missing or empty file is a
    // broken network, not a zero-config one: say so instead of letting
    // establish() fail with "At least one address must be specified".
    val yamlFile = AppPaths.tincYamlFile(netName)
    if (!yamlFile.isFile || yamlFile.length() == 0L)
      return fail(netName, getString(R.string.error_no_config_format, netName))
    val yaml = TincYaml(yamlFile)

    val (stanza, interfaceCfg) = try {
      val stanza = yaml.resolveNetwork(netName)
      if (stanza !in yaml.networkNames())
        return fail(netName, getString(R.string.error_no_config_format, netName))
      stanza to VpnInterfaceConfiguration.fromTincYaml(yaml, stanza)
    } catch (e: Exception) {
      return fail(netName, getString(R.string.error_config_invalid_format, netName, e.defaultMessage()), e)
    }
    if (interfaceCfg.addresses.isEmpty())
      return fail(netName, getString(R.string.error_no_address))

    var announced = remembered(netName, interfaceCfg)
    val localSubnets = activePhysicalIpv4Subnets()
    val deviceFd = try {
      try {
        buildInterface(netName, AnnouncedRoutes.apply(interfaceCfg, announced, localSubnets))
      } catch (e: IllegalArgumentException) {
        if (announced.isEmpty()) throw e
        // a remembered route the builder refuses must not lock the network out
        log.warn("Remembered routes {} refused ({}); connecting without them.", announced, e.defaultMessage())
        announced = emptyList()
        remember(netName, announced)
        buildInterface(netName, AnnouncedRoutes.apply(interfaceCfg, emptyList(), localSubnets))
      }
    } catch (e: TincYaml.InvalidConfigurationException) {
      return fail(netName, getString(R.string.error_config_invalid_format, netName, e.defaultMessage()), e)
    } catch (e: IllegalArgumentException) {
      return fail(netName, getString(R.string.error_config_invalid_format, netName, e.defaultMessage()), e)
    } catch (e: Exception) {
      return fail(netName, getString(R.string.error_iface_format, e.defaultMessage()), e)
    } ?: return fail(netName, getString(R.string.error_vpn_busy)) // not prepared: another VPN app took the slot

    val run = DaemonRun(++sessionCounter, 0)
    saveConnection(netName)
    baseCfg = interfaceCfg
    announcedRoutes = announced
    refusedRoutes = null
    TincVpnService.interfaceCfg = AnnouncedRoutes.apply(interfaceCfg, announced, localSubnets)
    TincVpnService.stanza = stanza
    tunFd = deviceFd
    synchronized(watcherLock) {
      session = run.session
    }
    if (announced.isNotEmpty()) log.info("Remembered announced routes: {}", announced)
    dispatch(Event.SessionStarted(netName, run, interfaceCfg.disconnectOnScreenOff))
    startRouteWatcher(netName, run.session)

    enterForeground(netName, suspended = false)
    if (interfaceCfg.disconnectOnScreenOff) screenStateReceiver.register(applicationContext)

    val startup = launchDaemon(netName, stanza, run)
    startup.whenComplete { _, exception ->
      if (exception != null) {
        log.error("tinc daemon did not start", exception)
        failedDaemonStart = true
        VpnStatus.set(ConnectionState.Failed(netName,
          getString(R.string.error_daemon_start_format, daemonFailureReason(netName, exception)),
          daemonLogTail(netName)))
      } else {
        log.info("tinc daemon started.")
        synchronized(watcherLock) {
          val curState = synchronized(TincVpnService) { state }
          if (session == run.session && curState is State.Connected && curState.run == run) {
            VpnStatus.set(ConnectionState.Connected(netName))
            if (interfaceCfg.reconnectOnNetworkChange) {
              connectivityChangeReceiver.registerWatcher(this@TincVpnService)
            }
          }
        }
      }
    }
    try {
      startup.get(STOP_TIMEOUT_S, TimeUnit.SECONDS)
    } catch (e: Exception) {
      // reported above; the daemon's exit ends the session through the state machine
    }
  }

  /**
   * Launch tincd as [run] on the kept tun fd. The future completes once the
   * daemon survived its startup delay (exceptionally if it did not).
   */
  private fun launchDaemon(netName: String, stanza: String, run: DaemonRun): CompletableFuture<Unit> {
    val fd = tunFd ?: return CompletableFuture.failedFuture(IllegalStateException("no tun fd"))
    daemonLaunchedAt = SystemClock.elapsedRealtime()
    try {
      fdServerSocket?.close()
    } catch (_: Exception) {
    }
    val serverSocket = LocalServerSocket(DEVICE_FD_ABSTRACT_SOCKET)
    fdServerSocket = serverSocket
    val fdDelivered = CompletableFuture<Unit>()
    Executor.runAsyncTask { serveDeviceFd(serverSocket, fd, fdDelivered) }

    val process = Tincd.start(netName, stanza, DEVICE_FD_ABSTRACT_SOCKET)
    daemon = process
    process.whenComplete { _, e ->
      log.info("tinc daemon {} exited{}.", run, if (e != null) ": ${(e.cause ?: e).defaultMessage()}" else "")
      dispatch(Event.DaemonExited(run))
    }

    return waitForDaemonStartup(process, fdDelivered).whenComplete { _, err ->
      try {
        serverSocket.close()
      } catch (_: Exception) {
      }
      if (fdServerSocket === serverSocket) fdServerSocket = null
      if (err == null) {
        Executor.runAsyncTask { DiagManager.onDaemonStarted(netName) }
      }
    }
  }

  // ---- state machine plumbing ----------------------------------------------

  private fun perform(action: Action) {
    log.info("Session action: {}", action)
    when (action) {
      is Action.StopDaemon -> suspendSession(action.netName, action.session)
      is Action.StartDaemon -> resumeSession(action.netName, action.run)
      is Action.ReplaceInterface -> replaceInterface(action.netName, action.run, action.routes)
      is Action.TearDown -> endSession(action.session, action.reason, stopService = true)
    }
  }

  /** Screen off: stop tincd, keep the tun (worker thread). */
  private fun suspendSession(netName: String, forSession: Long) {
    synchronized(watcherLock) {
      if (session != forSession) {
        log.info("Stale suspend for session {} ignored (current {}).", forSession, session)
        return
      }
      connectivityChangeReceiver.unregisterWatcher(this)
    }
    stopRouteWatcher()
    stopDaemon(netName)
    if (session != forSession) return
    updateNotification(netName, suspended = true)
    VpnStatus.set(ConnectionState.Paused(netName))
    log.info("Session suspended: tinc daemon stopped, VPN interface kept.")
  }

  /** Unlocked: relaunch tincd on the kept tun (worker thread). */
  private fun resumeSession(netName: String, run: DaemonRun) {
    if (session != run.session || tunFd == null) return
    // a stop that did not take (control socket gone?) must not leave two daemons
    if (daemon?.isDone == false) stopDaemon(netName)

    val cfg = interfaceCfg
    try {
      launchDaemon(netName, stanza ?: netName, run).get(STOP_TIMEOUT_S, TimeUnit.SECONDS)
    } catch (e: Exception) {
      log.error("Could not relaunch the tinc daemon after unlock.", e)
      resumeFailure = getString(R.string.error_resume_format, daemonFailureReason(netName, e))
      dispatch(Event.ResumeFailed(run))
      return
    }
    startRouteWatcher(netName, run.session)
    synchronized(watcherLock) {
      val curState = synchronized(TincVpnService) { state }
      if (session == run.session && curState is State.Connected && curState.run == run) {
        if (cfg?.reconnectOnNetworkChange == true) connectivityChangeReceiver.registerWatcher(this)
        updateNotification(netName, suspended = false)
        VpnStatus.set(ConnectionState.Connected(netName))
      }
    }
    log.info("Session resumed: tinc daemon relaunched ({}).", run)
  }

  /** The interface as the builder makes it for this session: the app itself stays outside, so tincd's own sockets do. */
  private fun buildInterface(netName: String, cfg: VpnInterfaceConfiguration): ParcelFileDescriptor? =
    Builder().setSession(netName)
      .applyCfg(cfg)
      .also { applyIgnoringException(it::addDisallowedApplication, BuildConfig.APPLICATION_ID) }
      // inherit metered property from underlying network
      .also { if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) it.setMetered(false) }
      .establish()

  /**
   * The announced routes changed (worker thread): stop tincd, establish the
   * interface again with them, relaunch tincd as [run] on the new fd. If the
   * builder refuses, the old interface and routes stay and that set is not
   * asked for again this session.
   */
  private fun replaceInterface(netName: String, run: DaemonRun, routes: List<CidrAddress>) {
    val base = baseCfg
    if (session != run.session || tunFd == null || base == null) return
    val cfg = AnnouncedRoutes.apply(base, routes, activePhysicalIpv4Subnets())
    synchronized(watcherLock) {
      connectivityChangeReceiver.unregisterWatcher(this)
    }
    stopDaemon(netName)
    var builderRejectedRoutes = false
    val fd = try {
      buildInterface(netName, cfg)
    } catch (e: Exception) {
      log.error("Could not rebuild the interface for routes {}: {}", routes, e.defaultMessage())
      builderRejectedRoutes = true
      null
    }
    if (fd != null) {
      val old = tunFd
      tunFd = fd
      interfaceCfg = cfg
      announcedRoutes = routes
      remember(netName, routes)
      try {
        old?.close()
      } catch (e: Exception) {
        log.warn("Closing the replaced tun fd: {}", e.defaultMessage())
      }
      log.info("Interface rebuilt; routes now {}, DNS {}", cfg.routes, cfg.dnsServers)
    } else if (!builderRejectedRoutes) {
      log.warn("establish() returned null during interface rebuild; ending revoked session.")
      setState(State.Idle)
      endSession(run.session, TearDownReason.REVOKED, stopService = true)
      return
    } else {
      refusedRoutes = routes
    }
    try {
      launchDaemon(netName, stanza ?: netName, run).get(STOP_TIMEOUT_S, TimeUnit.SECONDS)
    } catch (e: Exception) {
      log.error("Could not relaunch the tinc daemon on the rebuilt interface.", e)
      resumeFailure = getString(R.string.error_resume_format, daemonFailureReason(netName, e))
      dispatch(Event.ResumeFailed(run))
      return
    }
    synchronized(watcherLock) {
      val curState = synchronized(TincVpnService) { state }
      if (session == run.session && curState is State.Connected && curState.run == run) {
        if (base.reconnectOnNetworkChange) connectivityChangeReceiver.registerWatcher(this)
        VpnStatus.set(ConnectionState.Connected(netName))
      }
    }
  }

  private fun stopDaemon(netName: String) {
    val running = daemon ?: return
    if (running.isDone) return
    try {
      Tinc.stop(netName).get(STOP_TIMEOUT_S, TimeUnit.SECONDS)
    } catch (e: Exception) {
      log.warn("tinc stop failed: {}", (e.cause ?: e).defaultMessage())
    }
    try {
      running.get(STOP_TIMEOUT_S, TimeUnit.SECONDS)
    } catch (e: Exception) {
      if (!running.isDone) {
        log.warn("tinc daemon still running after stop; killing forcefully.")
        Tincd.killForcefully()
      }
    }
  }

  /**
   * End session [forSession] (worker thread): stop tincd, close the tun, leave
   * the foreground. A tear-down queued for a session that has since been
   * replaced does nothing, unless [anySession]. A null [forSession] was asked
   * for with no session up; the worker runs in order, so it applies to
   * whatever was started before it was queued (a connect still starting).
   */
  private fun endSession(forSession: Long?, reason: TearDownReason, stopService: Boolean, anySession: Boolean = false,
                         keepStatus: Boolean = false) {
    if (!anySession && forSession != null && forSession != session) {
      log.info("Stale tear-down for session {} ignored (current {}).", forSession, session)
      return
    }
    log.info("Ending session {} ({}).", session, reason)
    stopRouteWatcher()
    screenStateReceiver.unregister(applicationContext)
    val netName = getCurrentNetName()
    synchronized(watcherLock) {
      session = null
      connectivityChangeReceiver.unregisterWatcher(this)
    }

    netName?.let { stopDaemon(it) }
    try {
      fdServerSocket?.close()
    } catch (_: Exception) {
    }
    fdServerSocket = null
    try {
      tunFd?.close()
    } catch (e: Exception) {
      log.warn("Closing the tun fd: {}", e.defaultMessage())
    }
    tunFd = null
    daemon = null
    interfaceCfg = null
    baseCfg = null
    announcedRoutes = emptyList()
    refusedRoutes = null
    stanza = null
    session = null
    saveConnection(null)
    log.info("All tinc daemons stopped.")
    if (!keepStatus) VpnStatus.set(endStatus(netName, reason))
    failedDaemonStart = false
    resumeFailure = null

    leaveForeground()
    if (stopService) stopSelf()
  }

  // ---- foreground notification ---------------------------------------------

  private fun buildNotification(netName: String, suspended: Boolean): Notification {
    val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && manager.getNotificationChannel(NOTIFICATION_CHANNEL) == null)
      manager.createNotificationChannel(
        NotificationChannel(NOTIFICATION_CHANNEL, getString(R.string.notification_channel_vpn), NotificationManager.IMPORTANCE_LOW))

    val open = PendingIntentUtils.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_UPDATE_CURRENT)
    val disconnect = PendingIntent.getService(
      this, 1,
      Intent(this, TincVpnService::class.java).setAction(Actions.ACTION_DISCONNECT),
      PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0))

    return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL)
      .setSmallIcon(R.drawable.ic_stat_tincstack)
      .setContentTitle(getString(R.string.notification_connected_format, netName))
      .setContentText(getString(if (suspended) R.string.notification_paused else R.string.notification_running))
      .setContentIntent(open)
      .addAction(0, getString(R.string.main_disconnect), disconnect)
      .setOngoing(true)
      .setOnlyAlertOnce(true)
      .setShowWhen(false)
      .setCategory(NotificationCompat.CATEGORY_SERVICE)
      .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
      .build()
  }

  /**
   * Foreground for the session. A VpnService is exempt from the foreground-type
   * restrictions only as `systemExempted` ("VPN apps configured in Settings >
   * VPN", Android 14); `specialUse` is the declared fallback. Failing both, the
   * session still runs: the system's own binding to an established VpnService
   * keeps the process at foreground-service importance.
   */
  private fun enterForeground(netName: String, suspended: Boolean) {
    val notification = buildNotification(netName, suspended)
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      try {
        startForeground(NOTIFICATION_ID, notification)
        log.info("Running in the foreground.")
      } catch (e: Exception) {
        log.warn("Could not enter the foreground: {}", e.defaultMessage())
      }
      return
    }
    for ((type, label) in listOf(
      ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED to "systemExempted",
      ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE to "specialUse",
    )) {
      try {
        startForeground(NOTIFICATION_ID, notification, type)
        log.info("Running in the foreground ({}).", label)
        return
      } catch (e: Exception) {
        log.warn("Foreground type {} refused: {}", label, e.defaultMessage())
      }
    }
  }

  private fun updateNotification(netName: String, suspended: Boolean) {
    try {
      (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
        .notify(NOTIFICATION_ID, buildNotification(netName, suspended))
    } catch (e: Exception) {
      log.warn("Could not update the notification: {}", e.defaultMessage())
    }
  }

  private fun leaveForeground() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) stopForeground(Service.STOP_FOREGROUND_REMOVE)
    else @Suppress("DEPRECATION") stopForeground(true)
  }

  // ---- misc ----------------------------------------------------------------

  /** A connect that did not get as far as a session: say why, and stop. */
  private fun fail(netName: String?, msg: String, e: Throwable? = null) {
    if (e != null) log.error(msg, e) else log.error(msg)
    VpnStatus.set(ConnectionState.Failed(netName, msg))
    if (state is State.Idle && tunFd == null) {
      leaveForeground()
      stopSelf()
    }
  }

  /** What the UI shows once a session is over. */
  private fun endStatus(netName: String?, reason: TearDownReason): ConnectionState = when (reason) {
    TearDownReason.USER -> ConnectionState.Disconnected
    TearDownReason.REVOKED -> ConnectionState.Failed(netName, getString(R.string.error_revoked), lost = true)
    TearDownReason.RESUME_FAILED ->
      ConnectionState.Failed(netName, resumeFailure ?: getString(R.string.error_resume_format, getString(R.string.error_unknown)),
        netName?.let(::daemonLogTail), lost = true)
    TearDownReason.DAEMON_EXITED ->
      // a start failure was already reported with its own words
      (VpnStatus.current() as? ConnectionState.Failed)?.takeIf { failedDaemonStart }
        ?: ConnectionState.Failed(netName,
          getString(R.string.error_daemon_exited_format, netName?.let { daemonLogReason(it) } ?: getString(R.string.error_unknown)),
          netName?.let(::daemonLogTail), lost = true)
  }

  /** The daemon logs to its file, not to stderr: the reason is the last error line there. */
  private fun daemonFailureReason(netName: String, e: Throwable): String =
    daemonLogReason(netName) ?: (e.cause ?: e).defaultMessage()

  private fun daemonLogReason(netName: String): String? =
    AppPaths.logFile(netName).lastLines(40)
      .map { it.replace(Regex("^\\S+ \\S+ (ERROR|WARNING|NOTICE|INFO|DEBUG)?\\s*"), "") }
      .lastOrNull { l -> ERROR_HINTS.any { l.contains(it, ignoreCase = true) } }

  private fun daemonLogTail(netName: String): String =
    AppPaths.logFile(netName).lastLines(40).joinToString("\n")

  private fun serveDeviceFd(serverSocket: LocalServerSocket, deviceFd: ParcelFileDescriptor, fdDelivered: CompletableFuture<Unit>) {
    val socket = try {
      serverSocket.accept()
    } catch (e: Exception) {
      fdDelivered.completeExceptionally(e)
      return // closed before the daemon connected (it died during startup)
    }
    try {
      if (socket.peerCredentials.uid != App.getApplicationInfo().uid)
        throw AccessControlException("Peer UID mismatch.")

      // SCM_RIGHTS installs a new descriptor in the daemon; ours stays open
      socket.setFileDescriptorsForSend(arrayOf(deviceFd.fileDescriptor))
      socket.outputStream.write(0) // dummy write
      socket.outputStream.flush()
      fdDelivered.complete(Unit)
    } catch (e: Exception) {
      log.error("Error while serving device fd", e)
      fdDelivered.completeExceptionally(e)
    } finally {
      socket.close()
    }
  }

  private fun waitForDaemonStartup(process: CompletableFuture<Unit>, fdDelivered: CompletableFuture<Unit>) =
    Executor
      .runAsyncTask {
        val deadline = SystemClock.elapsedRealtime() + FD_DELIVERY_TIMEOUT_MS
        while (!fdDelivered.isDone && !process.isDone && SystemClock.elapsedRealtime() < deadline) {
          Thread.sleep(50L)
        }
        if (!process.isDone) {
          Thread.sleep(SETUP_DELAY)
        }
      }
      .thenCompose { if (process.isDone) process else Executor.runAsyncTask { Unit } }

  companion object {
    private val log by lazy { LoggerFactory.getLogger(TincVpnService::class.java)!! }

    private const val SETUP_DELAY = 300L // ms
    private const val FD_DELIVERY_TIMEOUT_MS = 5_000L // ms
    // announced routes: quiet right after a launch (the daemon is still
    // dialling, its view is empty), then quick polls while a fresh link brings
    // the graph in, then slow ones; a new set must be seen twice in a row
    private const val ROUTES_GRACE_MS = 4_000L
    private const val ROUTES_DROP_GRACE_MS = 20_000L
    private const val ROUTES_FAST_POLL_MS = 3_000L
    private const val ROUTES_FAST_PHASE_MS = 60_000L
    private const val ROUTES_SLOW_POLL_MS = 15_000L
    private const val ROUTES_TIMEOUT_S = 5L
    private val ERROR_HINTS = listOf("error", "can't", "cannot", "could not", "unable", "failed", "invalid", "denied", "refus")
    private const val STOP_TIMEOUT_S = 15L
    private const val DEVICE_FD_ABSTRACT_SOCKET = "${BuildConfig.APPLICATION_ID}.daemon.socket"
    private const val NOTIFICATION_CHANNEL = "vpn"
    private const val NOTIFICATION_ID = 1

    private val STORE_NAME = this::class.java.`package`!!.name
    private const val STORE_KEY_NETNAME = "netname"
    private const val STORE_KEY_ROUTES_PREFIX = "announced-routes:"

    private val context by lazy { App.getContext() }
    private val store by lazy { context.getSharedPreferences(STORE_NAME, Context.MODE_PRIVATE)!! }

    /** Session work, one at a time, in order. Process-wide: the state below is. */
    private val worker: ExecutorService = Executors.newSingleThreadExecutor { r -> Thread(r, "tinc-session") }
    private val watcherLock = Any()

    @Volatile private var instance: TincVpnService? = null
    @Volatile private var state: State = State.Idle
    private var sessionCounter = 0L

    // owned by the worker thread
    @Volatile private var session: Long? = null
    @Volatile private var interfaceCfg: VpnInterfaceConfiguration? = null
    @Volatile private var stanza: String? = null
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var fdServerSocket: LocalServerSocket? = null
    @Volatile private var daemon: CompletableFuture<Unit>? = null
    @Volatile private var failedDaemonStart = false
    @Volatile private var resumeFailure: String? = null
    /** The interface as the network configures it; [interfaceCfg] adds the announced routes to it. */
    @Volatile private var baseCfg: VpnInterfaceConfiguration? = null
    @Volatile private var announcedRoutes: List<CidrAddress> = emptyList()
    @Volatile private var refusedRoutes: List<CidrAddress>? = null
    @Volatile private var daemonLaunchedAt = 0L

    private val routeTimer = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "tinc-routes").apply { isDaemon = true } }
    @Volatile private var routeTask: ScheduledFuture<*>? = null
    private var routeCandidate: List<CidrAddress>? = null // timer thread only

    private val screenStateReceiver = ScreenStateReceiver { event -> dispatch(event) }

    private fun setState(s: State) = synchronized(this) { state = s }

    /**
     * Feed [event] to the state machine and queue the resulting actions on the
     * worker. The future completes when they have run.
     */
    private fun dispatch(event: Event): CompletableFuture<Unit> {
      val transition = synchronized(this) {
        SessionStateMachine.next(state, event).also { state = it.state }
      }
      if (transition.actions.isEmpty()) {
        if (event !is Event.DaemonExited) log.info("Session event {}: {} (no action)", event, transition.state)
        return CompletableFuture.completedFuture(Unit)
      }
      log.info("Session event {}: -> {} {}", event, transition.state, transition.actions)
      val done = CompletableFuture<Unit>()
      worker.submit {
        try {
          val service = instance
          transition.actions.forEach { action ->
            if (service != null) service.perform(action)
            else log.warn("No service instance for {}", action)
          }
          done.complete(Unit)
        } catch (e: Throwable) {
          log.error("Session action failed", e)
          done.completeExceptionally(e)
        }
      }
      return done
    }

    private fun remembered(netName: String, base: VpnInterfaceConfiguration): List<CidrAddress> =
      AnnouncedRoutes.deserialise(store.getString(STORE_KEY_ROUTES_PREFIX + netName, null))
        .filter { base.routeDefaultTraffic || !AnnouncedRoutes.isDefaultRoute(it) }
        .filter { r -> base.routes.none { AnnouncedRoutes.covers(it, r) } }

    private fun remember(netName: String, routes: List<CidrAddress>) =
      store.edit()
        .putString(STORE_KEY_ROUTES_PREFIX + netName, AnnouncedRoutes.serialise(routes))
        .apply()

    private fun startRouteWatcher(netName: String, forSession: Long) {
      stopRouteWatcher()
      scheduleRouteCheck(netName, forSession, ROUTES_FAST_POLL_MS)
    }

    private fun stopRouteWatcher() {
      routeTask?.cancel(false)
      routeTask = null
    }

    private fun scheduleRouteCheck(netName: String, forSession: Long, delayMs: Long) {
      routeTask = routeTimer.schedule(Runnable { routeCheck(netName, forSession) }, delayMs, TimeUnit.MILLISECONDS)
    }

    private fun routeCheck(netName: String, forSession: Long) {
      if (session != forSession) return
      try {
        pollRoutes(netName)
      } catch (e: Exception) {
        log.debug("Announced routes not read: {}", (e.cause ?: e).defaultMessage())
      }
      if (session != forSession) return
      val sinceLaunch = SystemClock.elapsedRealtime() - daemonLaunchedAt
      scheduleRouteCheck(netName, forSession, if (sinceLaunch < ROUTES_FAST_PHASE_MS) ROUTES_FAST_POLL_MS else ROUTES_SLOW_POLL_MS)
    }

    @Suppress("DEPRECATION")
    private fun activePhysicalIpv4Subnets(): List<CidrAddress> {
      try {
        val cm = instance?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return emptyList()
        val out = ArrayList<CidrAddress>()
        for (net in cm.allNetworks) {
          val caps = cm.getNetworkCapabilities(net) ?: continue
          if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
          val lp = cm.getLinkProperties(net) ?: continue
          for (la in lp.linkAddresses) {
            val addr = la.address
            val pfx = la.prefixLength
            if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress && pfx in 16..30) {
              val host = addr.hostAddress ?: continue
              AnnouncedRoutes.normalise(CidrAddress(host, pfx))?.let(out::add)
            }
          }
        }
        return out.distinct()
      } catch (_: Throwable) {
        return emptyList()
      }
    }

    /** Timer thread: ask for a rebuild once a new set of announced routes has been seen twice in a row. */
    private fun pollRoutes(netName: String) {
      val base = baseCfg
      if (state !is State.Connected || !isDaemonRunning() || base == null ||
        SystemClock.elapsedRealtime() - daemonLaunchedAt < ROUTES_GRACE_MS) {
        routeCandidate = null
        return
      }
      val peers = Tinc.dumpNodes(netName, reachable = true).get(ROUTES_TIMEOUT_S, TimeUnit.SECONDS).mapNotNull { PeerStatus.parseNode(it) }
      val self = peers.firstOrNull { it.self }?.name
      val reachable = peers.filter { it.reachable }.map { it.name }.toSet()
      if (self == null || reachable.none { it != self }) {
        if (announcedRoutes.isNotEmpty() && SystemClock.elapsedRealtime() - daemonLaunchedAt >= ROUTES_FAST_PHASE_MS) {
          if (routeCandidate != emptyList<CidrAddress>()) {
            routeCandidate = emptyList()
          } else {
            routeCandidate = null
            log.info("No reachable peers after startup; dropping remembered announced routes: {}", announcedRoutes)
            dispatch(Event.RoutesChanged(emptyList()))
          }
        } else {
          routeCandidate = null // still within initial grace/fast window: keep what we have
        }
        return
      }
      val subnets = AnnouncedRoutes.parse(Tinc.dumpSubnets(netName).get(ROUTES_TIMEOUT_S, TimeUnit.SECONDS))
      val routes = AnnouncedRoutes.select(subnets, self, reachable, base, localSubnets = activePhysicalIpv4Subnets())
      if (routes == announcedRoutes || routes == refusedRoutes) {
        routeCandidate = null
        return
      }
      val dropsExistingCoverage = announcedRoutes.any { old ->
        routes.none { new -> AnnouncedRoutes.covers(new, old) }
      }
      if (dropsExistingCoverage && SystemClock.elapsedRealtime() - daemonLaunchedAt < ROUTES_DROP_GRACE_MS) {
        routeCandidate = null // wait for slower peers/relays to finish handshaking before narrowing routes
        return
      }
      if (routes != routeCandidate) {
        routeCandidate = routes
        return
      }
      routeCandidate = null
      log.info("Announced routes changed: {} -> {}", announcedRoutes, routes)
      dispatch(Event.RoutesChanged(routes))
    }

    private fun saveConnection(netName: String?) =
      store.edit()
        .putString(STORE_KEY_NETNAME, netName)
        .apply()

    fun getCurrentNetName(): String? = store.getString(STORE_KEY_NETNAME, null)

    fun getCurrentInterfaceCfg() = interfaceCfg

    /** A session is up (tincd running, or stopped while the screen is locked). */
    fun isConnected() = state !is State.Idle

    /** tincd itself is running (false while a session is suspended). */
    fun isDaemonRunning() = !(daemon?.isDone ?: true)

    fun isSuspended() = state is State.Suspended

    fun forgetNetwork(netName: String) {
      try {
        val ed = store.edit().remove(STORE_KEY_ROUTES_PREFIX + netName)
        if (store.getString(STORE_KEY_NETNAME, null) == netName) {
          ed.remove(STORE_KEY_NETNAME)
        }
        ed.apply()
      } catch (_: Exception) {
      }
    }

    /**
     * Rebuild the live TUN interface and relaunch tincd on an already-active VPN session
     * (e.g. after routes, DNS, or Full-Tunnel settings changed in WebUI) without calling
     * `startService` from the background.
     */
    fun rebuildActiveSession(netName: String): CompletableFuture<Boolean> {
      if (!isConnected() || getCurrentNetName() != netName) {
        return CompletableFuture.completedFuture(false)
      }
      val done = CompletableFuture<Boolean>()
      worker.submit {
        try {
          val service = instance
          val curSession = session
          if (service == null || curSession == null || getCurrentNetName() != netName) {
            done.complete(false)
            return@submit
          }
          val yaml = TincYaml(AppPaths.tincYamlFile(netName))
          val newStanza = yaml.resolveNetwork(netName)
          val newBase = VpnInterfaceConfiguration.fromTincYaml(yaml, newStanza)
          baseCfg = newBase
          stanza = newStanza
          refusedRoutes = null
          val keptAnnounced = announcedRoutes
            .filter { newBase.routeDefaultTraffic || !AnnouncedRoutes.isDefaultRoute(it) }
            .filter { r ->
              newBase.routes.none { AnnouncedRoutes.covers(it, r) }
            }
          val curState = synchronized(TincVpnService) { state }
          when (curState) {
            is State.Connected -> {
              if (curState.run.session == curSession) {
                val nextRun = curState.run.next()
                setState(curState.copy(run = nextRun, suspendOnScreenOff = newBase.disconnectOnScreenOff))
                if (newBase.disconnectOnScreenOff) {
                  screenStateReceiver.register(service.applicationContext)
                } else {
                  screenStateReceiver.unregister(service.applicationContext)
                }
                service.replaceInterface(netName, nextRun, keptAnnounced)
                done.complete(isConnected())
              } else {
                done.complete(false)
              }
            }
            is State.Suspended -> {
              val cfg = AnnouncedRoutes.apply(newBase, keptAnnounced, service.activePhysicalIpv4Subnets())
              val fd = service.buildInterface(netName, cfg)
              if (fd != null) {
                val old = tunFd
                tunFd = fd
                interfaceCfg = cfg
                announcedRoutes = keptAnnounced
                remember(netName, keptAnnounced)
                try {
                  old?.close()
                } catch (_: Exception) {
                }
                done.complete(true)
              } else {
                setState(State.Idle)
                service.endSession(curSession, TearDownReason.REVOKED, stopService = true)
                done.complete(false)
              }
            }
            State.Idle -> done.complete(false)
          }
        } catch (e: Throwable) {
          log.error("Failed to rebuild active VPN session for {}", netName, e)
          done.completeExceptionally(e)
        }
      }
      return done
    }

    private fun isBackgroundStartRestriction(e: Throwable): Boolean =
      e is IllegalStateException ||
        e.javaClass.name == "android.app.ForegroundServiceStartNotAllowedException"

    /**
     * Attempt to start the VPN session, catching Android 12+ background foreground-service
     * restrictions cleanly instead of crashing the app process.
     */
    fun tryConnect(netName: String): Pair<Boolean, String?> {
      val wasActive = isConnected()
      return try {
        connect(netName)
        true to null
      } catch (e: Exception) {
        if (!wasActive) {
          VpnStatus.set(ConnectionState.Disconnected)
        }
        if (isBackgroundStartRestriction(e)) {
          log.warn("Background VPN start blocked by Android OS for {}: {}", netName, e.defaultMessage())
          false to "Cannot start VPN from background on Android 12+: open tincstack on the device first (${e.defaultMessage()})"
        } else {
          log.error("Could not start VPN service for {}", netName, e)
          false to "Could not start VPN service: ${e.defaultMessage()}"
        }
      }
    }

    fun connect(netName: String) {
      VpnStatus.set(ConnectionState.Connecting(netName))
      App.getContext().startService(
        Intent(App.getContext(), TincVpnService::class.java)
          .setAction(Actions.ACTION_CONNECT)
          .setData(Actions.buildNetworkUri(netName)))
    }

    fun disconnect() {
      try {
        App.getContext().startService(
          Intent(App.getContext(), TincVpnService::class.java)
            .setAction(Actions.ACTION_DISCONNECT))
      } catch (e: Exception) {
        if (isConnected()) {
          dispatch(Event.UserDisconnect)
        } else {
          log.warn("Disconnect ignored while service inactive: {}", e.defaultMessage())
        }
      }
    }
  }
}
