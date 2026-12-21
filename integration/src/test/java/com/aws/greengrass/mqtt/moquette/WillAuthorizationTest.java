/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.aws.greengrass.mqtt.moquette;

import com.aws.greengrass.clientdevices.auth.AuthorizationRequest;
import com.aws.greengrass.clientdevices.auth.api.ClientDevicesAuthServiceApi;
import com.aws.greengrass.clientdevices.auth.exception.InvalidSessionException;
import com.aws.greengrass.testcommons.testutilities.GGExtension;
import io.moquette.BrokerConstants;
import io.moquette.broker.Server;
import io.moquette.broker.config.IConfig;
import io.moquette.broker.config.MemoryConfig;
import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.MqttConnectOptions;
import org.eclipse.paho.client.mqttv3.MqttException;
import org.eclipse.paho.client.mqttv3.persist.MemoryPersistence;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static com.aws.greengrass.testcommons.testutilities.ExceptionLogProtector.ignoreExceptionOfType;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;

/**
 * Will authorization end to end: a real Moquette {@link Server} with the real {@link ClientDeviceAuthorizer}, a
 * mocked CDA service that hands out and validates sessions, and MQTT clients over plain TCP. The MQTT username
 * stands in for the client certificate PEM, which is what the authorizer receives under TLS.
 */
@ExtendWith({MockitoExtension.class, GGExtension.class})
@SuppressWarnings("PMD.CloseResource") // every client is registered in connect() and closed in stopBroker()
class WillAuthorizationTest {
    private static final String WILL_TOPIC = "will/topic";
    private static final String FORBIDDEN_TOPIC = "forbidden/topic";
    private static final String FORBIDDEN_PUBLISH_RESOURCE = "mqtt:topic:" + FORBIDDEN_TOPIC;
    private static final String WILL_PAYLOAD = "bye";
    private static final String CERT_A = "certA";
    private static final String CERT_B = "certB";
    private static final String CERT_SUBSCRIBER = "certSubscriber";
    private static final String DEVICE_CLIENT_ID = "device";
    private static final long TIMEOUT_SEC = 5;

    @Mock
    ClientDevicesAuthServiceApi cda;

    private final Set<String> openSessions = ConcurrentHashMap.newKeySet();
    private final AtomicInteger sessionSeq = new AtomicInteger();
    private final List<MqttClient> clients = new ArrayList<>();
    private Server server;

    @BeforeEach
    void mockCdaSessions() throws Exception {
        // a session id is "<cert>#<n>"; it is valid while it is open, and a publish on the forbidden topic is denied
        lenient().when(cda.getClientDeviceAuthToken(anyString(), anyMap())).thenAnswer(invocation -> {
            Map<String, String> credentials = invocation.getArgument(1);
            String session = credentials.get("certificatePem") + "#" + sessionSeq.incrementAndGet();
            openSessions.add(session);
            return session;
        });
        lenient().when(cda.authorizeClientDeviceAction(any(AuthorizationRequest.class))).thenAnswer(invocation -> {
            AuthorizationRequest request = invocation.getArgument(0);
            if (!openSessions.contains(request.getSessionId())) {
                throw new InvalidSessionException("Invalid session ID " + request.getSessionId());
            }
            return !FORBIDDEN_PUBLISH_RESOURCE.equals(request.getResource());
        });
        lenient().doAnswer(invocation -> openSessions.remove(invocation.getArgument(0)))
            .when(cda).closeClientDeviceAuthSession(anyString());
    }

    @AfterEach
    void stopBroker() {
        for (MqttClient client : clients) {
            try {
                if (client.isConnected()) {
                    client.disconnect();
                }
                client.close();
            } catch (MqttException ignore) {
                // the broker is stopped next, which drops anything still connected
            }
        }
        if (server != null) {
            server.stopServer();
        }
    }

    @Test
    void GIVEN_willOnForbiddenTopic_WHEN_connectionDrops_THEN_willIsNotDelivered() throws Exception {
        startBroker(false);
        BlockingQueue<String> received = subscribe(FORBIDDEN_TOPIC);
        MqttClient device = connect(DEVICE_CLIENT_ID, CERT_A, FORBIDDEN_TOPIC);

        dropConnection(device);

        awaitNoOpenSessions(CERT_A);
        assertThat(received.poll(1, TimeUnit.SECONDS), nullValue());
    }

    @Test
    void GIVEN_willOnAllowedTopic_WHEN_connectionDrops_THEN_willIsDelivered() throws Exception {
        startBroker(false);
        BlockingQueue<String> received = subscribe(WILL_TOPIC);
        MqttClient device = connect(DEVICE_CLIENT_ID, CERT_A, WILL_TOPIC);

        dropConnection(device);

        assertThat(received.poll(TIMEOUT_SEC, TimeUnit.SECONDS), is(WILL_PAYLOAD));
        awaitNoOpenSessions(CERT_A);
    }

    @Test
    void GIVEN_cdaSessionEvictedAfterConnect_WHEN_connectionDrops_THEN_willIsStillDelivered(ExtensionContext context)
        throws Exception {
        ignoreExceptionOfType(context, InvalidSessionException.class);
        startBroker(false);
        BlockingQueue<String> received = subscribe(WILL_TOPIC);
        MqttClient device = connect(DEVICE_CLIENT_ID, CERT_A, WILL_TOPIC);
        // CDA forgets the device's session, e.g. its session cache evicted it
        openSessions.removeAll(openSessionsOf(CERT_A));

        dropConnection(device);

        assertThat(received.poll(TIMEOUT_SEC, TimeUnit.SECONDS), is(WILL_PAYLOAD));
        awaitNoOpenSessions(CERT_A);
    }

    @Test
    void GIVEN_clientIdTakenOverByOtherCert_WHEN_bothDisconnect_THEN_willIsDeliveredAndNoSessionLeaks()
        throws Exception {
        startBroker(false);
        BlockingQueue<String> received = subscribe(WILL_TOPIC);
        connect(DEVICE_CLIENT_ID, CERT_A, WILL_TOPIC);

        // B takes over A's client ID with another certificate: A is kicked and its will is published as A
        MqttClient deviceB = connect(DEVICE_CLIENT_ID, CERT_B, null);
        assertThat(received.poll(TIMEOUT_SEC, TimeUnit.SECONDS), is(WILL_PAYLOAD));
        awaitNoOpenSessions(CERT_A);

        // B keeps working, and disconnecting it leaves nothing open
        deviceB.publish(WILL_TOPIC, "hello".getBytes(StandardCharsets.UTF_8), 0, false);
        assertThat(received.poll(TIMEOUT_SEC, TimeUnit.SECONDS), is("hello"));
        deviceB.disconnect();
        awaitNoOpenSessions(CERT_B);
    }

    @Test
    void GIVEN_rejectUnauthorizedWill_WHEN_connectWithForbiddenWill_THEN_connectionRefusedAndSessionClosed()
        throws Exception {
        startBroker(true);

        MqttException e = assertThrows(MqttException.class, () -> connect(DEVICE_CLIENT_ID, CERT_A, FORBIDDEN_TOPIC));

        assertThat(e.getReasonCode(), is((int) MqttException.REASON_CODE_NOT_AUTHORIZED));
        awaitNoOpenSessions(CERT_A);
    }

    @Test
    void GIVEN_rejectUnauthorizedWill_WHEN_duplicateConnectWithForbiddenWillRefused_THEN_liveConnectionKeepsWorking()
        throws Exception {
        startBroker(true);
        BlockingQueue<String> received = subscribe(WILL_TOPIC);
        MqttClient live = connect(DEVICE_CLIENT_ID, CERT_A, null);

        assertThrows(MqttException.class, () -> connect(DEVICE_CLIENT_ID, CERT_A, FORBIDDEN_TOPIC));

        assertThat(live.isConnected(), is(true));
        live.publish(WILL_TOPIC, "hello".getBytes(StandardCharsets.UTF_8), 0, false);
        assertThat(received.poll(TIMEOUT_SEC, TimeUnit.SECONDS), is("hello"));
        live.disconnect();
        awaitNoOpenSessions(CERT_A);
    }

    private void startBroker(boolean rejectUnauthorizedWill) throws IOException, InterruptedException {
        Properties props = new Properties();
        props.setProperty(IConfig.HOST_PROPERTY_NAME, "localhost");
        props.setProperty(IConfig.PORT_PROPERTY_NAME, "0");
        props.setProperty(IConfig.ALLOW_ANONYMOUS_PROPERTY_NAME, "false");
        props.setProperty(IConfig.PERSISTENCE_ENABLED_PROPERTY_NAME, "false");
        props.setProperty(IConfig.ENABLE_TELEMETRY_NAME, "false");
        props.setProperty(BrokerConstants.REJECT_UNAUTHORIZED_WILL, String.valueOf(rejectUnauthorizedWill));
        ClientDeviceAuthorizer authorizer = new ClientDeviceAuthorizer(cda);
        server = new Server();
        server.startServer(new MemoryConfig(props),
            Collections.singletonList(authorizer.new ConnectionTerminationListener()), null, authorizer, authorizer);
        // the bound port is recorded once the acceptor's bind future completes
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SEC);
        while (server.getPort() == 0 && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertThat(server.getPort(), is(not(0)));
    }

    private MqttClient connect(String clientId, String cert, String willTopic) throws MqttException {
        MqttClient client = new MqttClient("tcp://localhost:" + server.getPort(), clientId, new MemoryPersistence());
        clients.add(client);
        MqttConnectOptions options = new MqttConnectOptions();
        options.setCleanSession(true);
        options.setUserName(cert);
        if (willTopic != null) {
            options.setWill(willTopic, WILL_PAYLOAD.getBytes(StandardCharsets.UTF_8), 0, false);
        }
        client.connect(options);
        return client;
    }

    private BlockingQueue<String> subscribe(String topic) throws MqttException {
        BlockingQueue<String> received = new LinkedBlockingQueue<>();
        connect("subscriber", CERT_SUBSCRIBER, null).subscribe(topic, 0,
            (t, message) -> received.add(new String(message.getPayload(), StandardCharsets.UTF_8)));
        return received;
    }

    /** Closes the socket without a DISCONNECT packet, which is what makes the broker publish the will. */
    private static void dropConnection(MqttClient client) throws MqttException {
        client.disconnectForcibly(0, 0, false);
    }

    private List<String> openSessionsOf(String cert) {
        return openSessions.stream().filter(session -> session.startsWith(cert + "#")).collect(Collectors.toList());
    }

    private void awaitNoOpenSessions(String cert) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SEC);
        while (!openSessionsOf(cert).isEmpty() && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        assertThat(openSessionsOf(cert), empty());
    }
}
