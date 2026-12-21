/*
 * Copyright (c) 2012-2018 The original author or authors
 * ------------------------------------------------------
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License v1.0
 * and Apache License v2.0 which accompanies this distribution.
 *
 * The Eclipse Public License is available at
 * http://www.eclipse.org/legal/epl-v10.html
 *
 * The Apache License v2.0 is available at
 * http://www.opensource.org/licenses/apache2.0.php
 *
 * You may elect to redistribute this code under either of these licenses.
 */
package io.moquette.broker;

import io.moquette.broker.security.IAuthenticator;
import io.moquette.broker.security.IAuthorizatorPolicy;
import io.moquette.broker.security.PemUtils;
import io.moquette.broker.security.PermitAllAuthorizatorPolicy;
import io.moquette.broker.subscriptions.CTrieSubscriptionDirectory;
import io.moquette.interception.AbstractInterceptHandler;
import io.moquette.interception.BrokerInterceptor;
import io.moquette.interception.InterceptHandler;
import io.moquette.interception.messages.InterceptConnectionLostMessage;
import io.moquette.broker.subscriptions.ISubscriptionsDirectory;
import io.moquette.broker.subscriptions.Topic;
import io.moquette.persistence.MemorySubscriptionsRepository;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.mqtt.MqttConnectMessage;
import io.netty.handler.codec.mqtt.MqttMessageBuilders;
import io.netty.handler.codec.mqtt.MqttVersion;
import io.netty.handler.ssl.SslHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;

import static io.moquette.BrokerConstants.NO_BUFFER_FLUSH;
import static io.moquette.broker.MQTTConnectionPublishTest.memorySessionsRepository;
import static io.moquette.broker.NettyChannelAssertions.assertEqualsConnAck;
import static io.netty.handler.codec.mqtt.MqttConnectReturnCode.CONNECTION_ACCEPTED;
import static io.netty.handler.codec.mqtt.MqttConnectReturnCode.CONNECTION_REFUSED_BAD_USER_NAME_OR_PASSWORD;
import static io.netty.handler.codec.mqtt.MqttConnectReturnCode.CONNECTION_REFUSED_IDENTIFIER_REJECTED;
import static io.netty.handler.codec.mqtt.MqttConnectReturnCode.CONNECTION_REFUSED_NOT_AUTHORIZED;
import static java.util.Collections.singleton;
import static java.util.Collections.singletonMap;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class MQTTConnectionConnectTest {

    private static final String FAKE_CLIENT_ID = "FAKE_123";
    private static final String TEST_USER = "fakeuser";
    private static final String TEST_PWD = "fakepwd";
    private static final String EVIL_TEST_USER = "eviluser";
    private static final String EVIL_TEST_PWD = "unsecret";

    private MQTTConnection sut;
    private EmbeddedChannel channel;
    private SessionRegistry sessionRegistry;
    private MqttMessageBuilders.ConnectBuilder connMsg;
    private static final BrokerConfiguration CONFIG = new BrokerConfiguration(true, true, false, NO_BUFFER_FLUSH);
    private IAuthenticator mockAuthenticator;
    private PostOffice postOffice;
    private MemoryQueueRepository queueRepository;
    private ScheduledExecutorService scheduler;

    @BeforeEach
    public void setUp() {
        scheduler = Executors.newScheduledThreadPool(1);
        connMsg = MqttMessageBuilders.connect().protocolVersion(MqttVersion.MQTT_3_1).cleanSession(true);

        mockAuthenticator = new MockAuthenticator(singleton(FAKE_CLIENT_ID), singletonMap(TEST_USER, TEST_PWD));

        ISubscriptionsDirectory subscriptions = new CTrieSubscriptionDirectory();
        ISubscriptionsRepository subscriptionsRepository = new MemorySubscriptionsRepository();
        subscriptions.init(subscriptionsRepository);
        queueRepository = new MemoryQueueRepository();

        final PermitAllAuthorizatorPolicy authorizatorPolicy = new PermitAllAuthorizatorPolicy();
        final Authorizator permitAll = new Authorizator(authorizatorPolicy);
        final SessionEventLoopGroup loopsGroup = new SessionEventLoopGroup(ConnectionTestUtils.NO_OBSERVERS_INTERCEPTOR, 1024);
        sessionRegistry = new SessionRegistry(subscriptions, memorySessionsRepository(), queueRepository, permitAll, scheduler, loopsGroup);
        postOffice = new PostOffice(subscriptions, new MemoryRetainedRepository(), sessionRegistry,
                                    ConnectionTestUtils.NO_OBSERVERS_INTERCEPTOR, permitAll, loopsGroup);

        sut = createMQTTConnection(CONFIG);
        channel = (EmbeddedChannel) sut.channel;
    }

    @AfterEach
    public void tearDown() {
        scheduler.shutdown();
    }

    private MQTTConnection createMQTTConnection(BrokerConfiguration config) {
        EmbeddedChannel channel = new EmbeddedChannel();
        return createMQTTConnection(config, channel, postOffice);
    }

    private MQTTConnection createMQTTConnectionWithPostOffice(BrokerConfiguration config, PostOffice postOffice) {
        EmbeddedChannel channel = new EmbeddedChannel();
        return createMQTTConnection(config, channel, postOffice);
    }

    private MQTTConnection createMQTTConnection(BrokerConfiguration config, Channel channel, PostOffice postOffice) {
        return new MQTTConnection(channel, config, mockAuthenticator, sessionRegistry, postOffice);
    }

    private SslHandler createFakeSslHandler(Certificate peerCert) throws SSLPeerUnverifiedException {
        SSLEngine mockSslEngine = mock(SSLEngine.class);
        SslHandler sslHandler = new FakeSslHandler(mockSslEngine);

        SSLSession mockSslSession = mock(SSLSession.class);
        when(mockSslEngine.getSession()).thenReturn(mockSslSession);
        when(mockSslSession.getPeerCertificates()).thenReturn(new Certificate[]{peerCert});

        return sslHandler;
    }

    @Test
    public void testZeroByteClientIdWithCleanSession() throws InterruptedException, ExecutionException {
        // Connect message with clean session set to true and client id is null.
        MqttConnectMessage msg = MqttMessageBuilders.connect()
            .protocolVersion(MqttVersion.MQTT_3_1_1)
            .clientId(null)
            .cleanSession(true)
            .build();

        sut.processConnect(msg).completableFuture().get();
        assertEqualsConnAck("Connection must be accepted", CONNECTION_ACCEPTED, channel.readOutbound());
        assertNotNull("unique clientid must be generated", sut.getClientId());
        assertTrue(sessionRegistry.retrieve(sut.getClientId()).isClean(), "clean session flag must be true");
        assertTrue(channel.isOpen(), "Connection must be open");
    }

    @Test
    public void invalidAuthentication() {
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID)
            .username(TEST_USER + "_fake")
            .password(TEST_PWD)
            .build();

        // Exercise
        sut.processConnect(msg);

        // Verify
        assertEqualsConnAck(CONNECTION_REFUSED_BAD_USER_NAME_OR_PASSWORD, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection should be closed by the broker.");
    }

    @Test
    public void testConnect_badClientID() throws ExecutionException, InterruptedException {
        connMsg.clientId("extremely_long_clientID_greater_than_23").build();

        // Exercise
        sut.processConnect(connMsg.clientId("extremely_long_clientID_greater_than_23").build()).completableFuture().get();

        // Verify
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());
    }

    @Test
    public void testWillIsAccepted() throws ExecutionException, InterruptedException {
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).willFlag(true)
            .willTopic("topic").willMessage("Topic message").build();

        // Exercise
        sut.processConnect(msg).completableFuture().get();

        // Verify
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());
        assertTrue(channel.isOpen(), "Connection is accepted and therefore should remain open");
    }

    @Disabled("already covered by testWillMessageIsFiredOnClientKeepAliveExpiry and testWillMessageIsPublishedOnClientBadDisconnection")
    @Test
    public void testWillIsFired() throws ExecutionException, InterruptedException {
        final PostOffice postOfficeMock = mock(PostOffice.class);
        sut = createMQTTConnectionWithPostOffice(CONFIG, postOfficeMock);
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).willFlag(true)
            .willTopic("topic").willMessage("Topic message").build();
        sut.processConnect(msg).completableFuture().get();

        // Exercise
        sut.handleConnectionLost();

        // Verify
        verify(postOfficeMock).fireWill(any(Session.Will.class), eq(FAKE_CLIENT_ID), isNull());
        assertFalse(sut.isConnected(), "Connection MUST be disconnected");
    }

    @Test
    public void testWillIsFiredWithAuthenticatedUsername() throws ExecutionException, InterruptedException {
        // Pins that processConnectionLost hands the channel username (the cert PEM under Greengrass) to fireWill.
        final CountDownLatch connLost = new CountDownLatch(1);
        final PostOffice postOfficeSpy = spy(createPostOffice(new BrokerInterceptor(connectionLostRecorder(connLost)),
            new PermitAllAuthorizatorPolicy()));
        sut = createMQTTConnectionWithPostOffice(CONFIG, postOfficeSpy);
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(TEST_USER).password(TEST_PWD)
            .willFlag(true).willTopic("topic").willMessage("Topic message").build();
        sut.processConnect(msg).completableFuture().get();
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());

        // Exercise
        sut.handleConnectionLost();

        // Verify: connection lost is processed on the session loop, wait for it to be dispatched before asserting
        assertTrue(connLost.await(5, TimeUnit.SECONDS), "connectionLost must be dispatched");
        verify(postOfficeSpy).fireWill(any(Session.Will.class), eq(FAKE_CLIENT_ID), eq(TEST_USER));
        assertFalse(sut.isConnected(), "Connection MUST be disconnected");
        postOfficeSpy.terminate();
    }

    @Test
    public void willIsAuthorizedBeforeConnectionLostIsDispatched() throws ExecutionException, InterruptedException {
        // under Greengrass, connection lost closes the device's auth session, so authorizing the will after it
        // would fail or mint a session that is never closed
        final CountDownLatch connLost = new CountDownLatch(1);
        final AtomicBoolean willAuthorizedAfterConnLost = new AtomicBoolean();
        final IAuthorizatorPolicy policy = mock(IAuthorizatorPolicy.class);
        when(policy.canWrite(any(Topic.class), any(), anyString())).thenAnswer(invocation -> {
            willAuthorizedAfterConnLost.set(connLost.getCount() == 0);
            return true;
        });
        final PostOffice po = createPostOffice(new BrokerInterceptor(connectionLostRecorder(connLost)), policy);
        sut = createMQTTConnectionWithPostOffice(CONFIG, po);
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(TEST_USER).password(TEST_PWD)
            .willFlag(true).willTopic("topic").willMessage("bye").build();
        sut.processConnect(msg).completableFuture().get();
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());

        // Exercise
        sut.handleConnectionLost();

        // Verify
        assertTrue(connLost.await(5, TimeUnit.SECONDS), "connectionLost must be dispatched");
        verify(policy).canWrite(eq(new Topic("topic")), eq(TEST_USER), eq(FAKE_CLIENT_ID));
        assertFalse(willAuthorizedAfterConnLost.get(), "will must be authorized before connection lost is dispatched");
        po.terminate();
    }

    @Test
    public void acceptAnonymousClient() throws ExecutionException, InterruptedException {
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).build();

        // Exercise
        sut.processConnect(msg).completableFuture().get();

        // Verify
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());
        assertTrue(channel.isOpen(), "Connection is accepted and therefore must remain open");
    }

    @Test
    public void validAuthentication() throws ExecutionException, InterruptedException {
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID)
            .username(TEST_USER).password(TEST_PWD).build();

        // Exercise
        sut.processConnect(msg).completableFuture().get();

        // Verify
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());
        assertTrue(channel.isOpen(), "Connection is accepted and therefore must remain open");
    }

    private PostOffice createPostOffice(BrokerInterceptor interceptor, IAuthorizatorPolicy policy) {
        final ISubscriptionsDirectory subscriptions = new CTrieSubscriptionDirectory();
        subscriptions.init(new MemorySubscriptionsRepository());
        final SessionEventLoopGroup loopsGroup = new SessionEventLoopGroup(ConnectionTestUtils.NO_OBSERVERS_INTERCEPTOR, 1024);
        return new PostOffice(subscriptions, new MemoryRetainedRepository(), sessionRegistry, interceptor,
            new Authorizator(policy), loopsGroup);
    }

    private PostOffice createPostOfficeDenyingWillTopic(String willTopic) {
        IAuthorizatorPolicy denyWill = mock(IAuthorizatorPolicy.class);
        when(denyWill.canWrite(any(Topic.class), any(), anyString())).thenReturn(true);
        when(denyWill.canWrite(eq(new Topic(willTopic)), eq(TEST_USER), eq(FAKE_CLIENT_ID))).thenReturn(false);
        return createPostOffice(ConnectionTestUtils.NO_OBSERVERS_INTERCEPTOR, denyWill);
    }

    private static List<InterceptHandler> connectionLostRecorder(CountDownLatch connLost) {
        return Collections.singletonList(new AbstractInterceptHandler() {
            @Override
            public String getID() {
                return "test-conn-lost-recorder";
            }

            @Override
            public void onConnectionLost(InterceptConnectionLostMessage msg) {
                connLost.countDown();
            }

            @Override
            public void onSessionLoopError(Throwable error) {
            }
        });
    }

    @Test
    public void rejectConnectWithUnauthorizedWillWhenFlagEnabled() {
        final BrokerConfiguration rejectWill = new BrokerConfiguration(true, true, false, NO_BUFFER_FLUSH, false, true);
        sut = createMQTTConnectionWithPostOffice(rejectWill, createPostOfficeDenyingWillTopic("forbidden"));
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(TEST_USER).password(TEST_PWD)
            .willFlag(true).willTopic("forbidden").willMessage("bye").build();

        // Exercise
        sut.processConnect(msg);

        // Verify
        assertEqualsConnAck(CONNECTION_REFUSED_NOT_AUTHORIZED, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection must be closed by the broker");
        assertNull(sessionRegistry.retrieve(FAKE_CLIENT_ID), "No session must be created");
    }

    @Test
    public void acceptConnectWithAuthorizedWillWhenFlagEnabled() throws ExecutionException, InterruptedException {
        final BrokerConfiguration rejectWill = new BrokerConfiguration(true, true, false, NO_BUFFER_FLUSH, false, true);
        sut = createMQTTConnectionWithPostOffice(rejectWill, createPostOfficeDenyingWillTopic("forbidden"));
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(TEST_USER).password(TEST_PWD)
            .willFlag(true).willTopic("allowed").willMessage("bye").build();

        // Exercise
        sut.processConnect(msg).completableFuture().get();

        // Verify
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());
        assertTrue(channel.isOpen(), "Connection is accepted and therefore must remain open");
        assertNotNull(sessionRegistry.retrieve(FAKE_CLIENT_ID));
    }

    @Test
    public void acceptConnectWithWillAuthorizedForPeerCertWhenFlagEnabled()
        throws CertificateEncodingException, IOException, ExecutionException, InterruptedException {
        // with peer_certificate_as_username the will must be authorized for the certificate on the channel,
        // not for the username in the CONNECT payload
        Certificate peerCertificate = mock(Certificate.class);
        when(peerCertificate.getEncoded()).thenReturn("PEER_CERT".getBytes(StandardCharsets.UTF_8));
        final String certPem = PemUtils.certificatesToPem(peerCertificate);
        mockAuthenticator = mock(IAuthenticator.class);
        when(mockAuthenticator.checkValid(eq(FAKE_CLIENT_ID), eq(certPem), any())).thenReturn(true);
        IAuthorizatorPolicy allowCertOnly = mock(IAuthorizatorPolicy.class);
        when(allowCertOnly.canWrite(eq(new Topic("topic")), eq(certPem), eq(FAKE_CLIENT_ID))).thenReturn(true);
        final PostOffice po = createPostOffice(ConnectionTestUtils.NO_OBSERVERS_INTERCEPTOR, allowCertOnly);

        sut = createMQTTConnectionWithPostOffice(new BrokerConfiguration(false, false, false, NO_BUFFER_FLUSH, true, true), po);
        channel = (EmbeddedChannel) sut.channel;
        channel.pipeline().addFirst("ssl", createFakeSslHandler(peerCertificate));

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(EVIL_TEST_USER).password(EVIL_TEST_PWD)
            .willFlag(true).willTopic("topic").willMessage("bye").build();

        // Exercise
        sut.processConnect(msg).completableFuture().get();

        // Verify
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());
        assertTrue(channel.isOpen(), "Connection is accepted and therefore must remain open");
        po.terminate();
    }

    @Test
    public void acceptConnectWithUnauthorizedWillWhenFlagDisabled() throws ExecutionException, InterruptedException {
        sut = createMQTTConnectionWithPostOffice(CONFIG, createPostOfficeDenyingWillTopic("forbidden"));
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(TEST_USER).password(TEST_PWD)
            .willFlag(true).willTopic("forbidden").willMessage("bye").build();

        // Exercise
        sut.processConnect(msg).completableFuture().get();

        // Verify
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());
        assertTrue(channel.isOpen(), "Connection is accepted and therefore must remain open");
        assertNotNull(sessionRegistry.retrieve(FAKE_CLIENT_ID));
    }

    @Test
    public void rejectConnectWithInvalidWillTopicWhenFlagEnabled() {
        // permitAll postOffice from setUp: rejection is driven by the invalid topic, not by canWrite
        sut = createMQTTConnection(new BrokerConfiguration(true, true, false, NO_BUFFER_FLUSH, false, true));
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(TEST_USER).password(TEST_PWD)
            .willFlag(true).willTopic("a/#/b").willMessage("bye").build();

        // Exercise
        sut.processConnect(msg);

        // Verify
        assertEqualsConnAck(CONNECTION_REFUSED_NOT_AUTHORIZED, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection must be closed by the broker");
        assertNull(sessionRegistry.retrieve(FAKE_CLIENT_ID), "No session must be created");
    }

    @Test
    public void rejectConnectClosesAuthSessionWhenFlagEnabled() throws InterruptedException {
        final CountDownLatch connLost = new CountDownLatch(1);
        final IAuthorizatorPolicy denyWill = mock(IAuthorizatorPolicy.class);
        when(denyWill.canWrite(any(Topic.class), any(), anyString())).thenReturn(false);
        final PostOffice po = createPostOffice(new BrokerInterceptor(connectionLostRecorder(connLost)), denyWill);

        sut = createMQTTConnectionWithPostOffice(
            new BrokerConfiguration(true, true, false, NO_BUFFER_FLUSH, false, true), po);
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(TEST_USER).password(TEST_PWD)
            .willFlag(true).willTopic("forbidden").willMessage("bye").build();

        // Exercise
        sut.processConnect(msg);

        // Verify: CDA auth session must be torn down via the connection-lost interceptor
        assertEqualsConnAck(CONNECTION_REFUSED_NOT_AUTHORIZED, channel.readOutbound());
        assertTrue(connLost.await(5, TimeUnit.SECONDS), "connectionLost must be dispatched to close the auth session");
        po.terminate();
    }

    @Test
    public void connectionLostCompletesWhenWillAuthorizerThrows()
        throws ExecutionException, InterruptedException, TimeoutException {
        final CountDownLatch connLost = new CountDownLatch(1);
        final IAuthorizatorPolicy throwingWill = mock(IAuthorizatorPolicy.class);
        when(throwingWill.canWrite(any(Topic.class), any(), anyString()))
            .thenThrow(new IllegalArgumentException("Certificate PEM is empty"));
        final PostOffice po = createPostOffice(new BrokerInterceptor(connectionLostRecorder(connLost)), throwingWill);

        sut = createMQTTConnectionWithPostOffice(CONFIG, po);
        channel = (EmbeddedChannel) sut.channel;

        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).username(TEST_USER).password(TEST_PWD)
            .willFlag(true).willTopic("topic").willMessage("bye").build();
        sut.processConnect(msg).completableFuture().get();
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());

        // Exercise
        sut.handleConnectionLost();

        // Verify: the failure must not escape the session loop, so the session is still closed and
        // connection-lost is still dispatched (which is what closes the CDA auth session)
        assertTrue(connLost.await(5, TimeUnit.SECONDS),
            "connectionLost must be dispatched even when will authorization throws");
        assertFalse(sut.isConnected(), "Connection MUST be disconnected");

        // and the same client ID can reconnect, which requires its session loop to still be running
        final MQTTConnection reconnect = createMQTTConnectionWithPostOffice(CONFIG, po);
        reconnect.processConnect(msg).completableFuture().get(5, TimeUnit.SECONDS);
        assertEqualsConnAck(CONNECTION_ACCEPTED, ((EmbeddedChannel) reconnect.channel).readOutbound());
        po.terminate();
    }

    @Test
    public void noPasswdAuthentication() {
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID)
            .username(TEST_USER)
            .build();

        // Exercise
        sut.processConnect(msg);

        // Verify
        assertEqualsConnAck(CONNECTION_REFUSED_BAD_USER_NAME_OR_PASSWORD, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection must be closed by the broker");
    }

    @Test
    public void peerCertAsUsernameAuthentication() throws CertificateEncodingException, IOException, InterruptedException {
        final byte[] PEER_CERT_BYTES = "PEER_CERT".getBytes(StandardCharsets.UTF_8);
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).build();
        BrokerConfiguration config = new BrokerConfiguration(false, false, false, 100, true);
        Certificate peerCertificate = mock(Certificate.class);

        // Add SslHandler to channel
        sut = createMQTTConnection(config);
        channel = (EmbeddedChannel) sut.channel;
        channel.pipeline().addFirst("ssl", createFakeSslHandler(peerCertificate));

        when(peerCertificate.getEncoded()).thenReturn(PEER_CERT_BYTES);
        mockAuthenticator = new MockAuthenticator(singleton(FAKE_CLIENT_ID),
            singletonMap(PemUtils.certificatesToPem(peerCertificate), null));

        // Exercise
        final MQTTConnection sslConnection = createMQTTConnection(config, sut.channel, postOffice);
        sslConnection.processConnect(msg);

        // Verify
        Thread.sleep(100);
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());
        assertTrue(channel.isOpen(), "Connection is accepted and therefore must remain open");
    }

    @Test
    public void peerCertAsUsernameAuthentication_badCert() throws CertificateEncodingException, IOException, InterruptedException {
        final byte[] PEER_CERT_BYTES = "BAD_PEER_CERT".getBytes(StandardCharsets.UTF_8);
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).build();
        BrokerConfiguration config = new BrokerConfiguration(false, false, false, 100, true);
        Certificate peerCertificate = mock(Certificate.class);

        // Add SslHandler to channel
        sut = createMQTTConnection(config);
        channel = (EmbeddedChannel) sut.channel;
        channel.pipeline().addFirst("ssl", createFakeSslHandler(peerCertificate));

        when(peerCertificate.getEncoded()).thenReturn(PEER_CERT_BYTES);
        mockAuthenticator = new MockAuthenticator(singleton(FAKE_CLIENT_ID), new HashMap<>());

        // Exercise
        final MQTTConnection sslConnection = createMQTTConnection(config, sut.channel, postOffice);
        sslConnection.processConnect(msg);

        // Verify
        Thread.sleep(100);
        assertEqualsConnAck(CONNECTION_REFUSED_BAD_USER_NAME_OR_PASSWORD, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection must be closed by the broker");
    }

    @Test
    public void prohibitAnonymousClient() {
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID).build();
        BrokerConfiguration config = new BrokerConfiguration(false, true, false, NO_BUFFER_FLUSH);

        sut = createMQTTConnection(config);
        channel = (EmbeddedChannel) sut.channel;

        // Exercise
        sut.processConnect(msg);

        // Verify
        assertEqualsConnAck(CONNECTION_REFUSED_BAD_USER_NAME_OR_PASSWORD, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection must be closed by the broker");
    }

    @Test
    public void prohibitAnonymousClient_providingUsername() {
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID)
            .username(TEST_USER + "_fake")
            .build();
        BrokerConfiguration config = new BrokerConfiguration(false, true, false, NO_BUFFER_FLUSH);

        createMQTTConnection(config);

        // Exercise
        sut.processConnect(msg);

        // Verify
        assertEqualsConnAck(CONNECTION_REFUSED_BAD_USER_NAME_OR_PASSWORD, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection should be closed by the broker.");
    }

    @Test
    public void testZeroByteClientIdNotAllowed() {
        BrokerConfiguration config = new BrokerConfiguration(false, false, false, NO_BUFFER_FLUSH);

        sut = createMQTTConnection(config);
        channel = (EmbeddedChannel) sut.channel;

        // Connect message with clean session set to true and client id is null.
        MqttConnectMessage msg = connMsg.clientId(null)
            .protocolVersion(MqttVersion.MQTT_3_1_1)
            .cleanSession(true)
            .build();

        sut.processConnect(msg);
        assertEqualsConnAck("Zero byte client identifiers are not allowed",
                            CONNECTION_REFUSED_IDENTIFIER_REJECTED, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection must closed");
    }

    @Test
    public void testZeroByteClientIdWithoutCleanSession() {
        // Allow zero byte client ids
        // Connect message without clean session set to true but client id is still null
        MqttConnectMessage msg = MqttMessageBuilders.connect().clientId(null).protocolVersion(MqttVersion.MQTT_3_1_1)
            .build();

        sut.processConnect(msg);
        assertEqualsConnAck("Identifier must be rejected due to having clean session set to false",
                            CONNECTION_REFUSED_IDENTIFIER_REJECTED, channel.readOutbound());
        assertFalse(channel.isOpen(), "Connection must be closed by the broker");
    }

    @Test
    public void testBindWithSameClientIDBadCredentialsDoesntDropExistingClient() throws ExecutionException, InterruptedException {
        // Connect a client1
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID)
            .username(TEST_USER)
            .password(TEST_PWD)
            .build();
        sut.processConnect(msg).completableFuture().get();
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());

        // create another connect same clientID but with bad credentials
        MqttConnectMessage evilClientConnMsg = MqttMessageBuilders.connect()
            .protocolVersion(MqttVersion.MQTT_3_1)
            .clientId(FAKE_CLIENT_ID)
            .username(EVIL_TEST_USER)
            .password(EVIL_TEST_PWD)
            .build();

        EmbeddedChannel evilChannel = new EmbeddedChannel();

        // Exercise
        BrokerConfiguration config = new BrokerConfiguration(true, true, false, NO_BUFFER_FLUSH);
        final MQTTConnection evilConnection = createMQTTConnection(config, evilChannel, postOffice);
        evilConnection.processConnect(evilClientConnMsg);

        // Verify
        // the evil client gets a not auth notification
        assertEqualsConnAck(CONNECTION_REFUSED_BAD_USER_NAME_OR_PASSWORD, evilChannel.readOutbound());
        // the good client remains connected
        assertTrue(channel.isOpen(), "Original connected client must remain connected");
        assertFalse(evilChannel.isOpen(), "Channel trying to connect with bad credentials must be closed");
    }

    @Test
    public void testForceClientDisconnection_issue116() throws ExecutionException, InterruptedException {
        MqttConnectMessage msg = connMsg.clientId(FAKE_CLIENT_ID)
            .username(TEST_USER)
            .password(TEST_PWD)
            .build();
        sut.processConnect(msg).completableFuture().get();
        assertEqualsConnAck(CONNECTION_ACCEPTED, channel.readOutbound());

        // now create another connection and check the new one closes the older
        MQTTConnection anotherConnection = createMQTTConnection(CONFIG);
        anotherConnection.processConnect(msg).completableFuture().get();
        EmbeddedChannel anotherChannel = (EmbeddedChannel) anotherConnection.channel;
        assertEqualsConnAck(CONNECTION_ACCEPTED, anotherChannel.readOutbound());

        // Verify
        assertFalse(channel.isOpen(), "First 'FAKE_CLIENT_ID' channel MUST be closed by the broker");
        assertTrue(anotherChannel.isOpen(), "Second 'FAKE_CLIENT_ID' channel MUST be still open");
    }

    @Test
    public void testMessageIdGeneration() {
        for (int i = 0; i < 65_536; i++) {
            int nextPacketId = sut.nextPacketId();
            assertTrue(nextPacketId > 0, "Packet ID must be > 0");
            assertTrue(nextPacketId <= 65_535, "Packet ID must be <= 65_535");
        }
    }

    class FakeSslHandler extends SslHandler {
        private ChannelOutboundHandlerAdapter outboundAdapter;

        public FakeSslHandler(SSLEngine engine) {
            super(engine);
            outboundAdapter = new ChannelOutboundHandlerAdapter();
        }

        @Override
        public void bind(ChannelHandlerContext ctx, SocketAddress localAddress, ChannelPromise promise) throws Exception {
            outboundAdapter.bind(ctx, localAddress, promise);
        }

        @Override
        public void connect(ChannelHandlerContext ctx, SocketAddress remoteAddress, SocketAddress localAddress, ChannelPromise promise) throws Exception {
            outboundAdapter.connect(ctx, remoteAddress, localAddress, promise);
        }

        @Override
        public void deregister(ChannelHandlerContext ctx, ChannelPromise promise) throws Exception {
            outboundAdapter.deregister(ctx, promise);
        }

        @Override
        public void disconnect(ChannelHandlerContext ctx, ChannelPromise promise) throws Exception {
            outboundAdapter.disconnect(ctx, promise);
        }

        @Override
        public void close(ChannelHandlerContext ctx, ChannelPromise promise) throws Exception {
            outboundAdapter.close(ctx, promise);
        }

        @Override
        public void read(ChannelHandlerContext ctx) throws Exception {
            outboundAdapter.read(ctx);
        }

        @Override
        public void write(ChannelHandlerContext ctx, Object msg, ChannelPromise promise) throws Exception {
            outboundAdapter.write(ctx, msg, promise);
        }

        @Override
        public void flush(ChannelHandlerContext ctx) throws Exception {
            outboundAdapter.flush(ctx);
        }
    }
}
