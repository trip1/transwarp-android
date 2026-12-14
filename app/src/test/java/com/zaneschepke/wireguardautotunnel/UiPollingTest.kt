package com.zaneschepke.wireguardautotunnel

import androidx.lifecycle.Lifecycle.State.*
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.components.pollPeers
import com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.components.pollClock
import kotlinx.coroutines.*
import kotlinx.coroutines.test.*
import org.junit.Assert.assertEquals
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class UiPollingTest : LifecycleOwner {
    override val lifecycle = LifecycleRegistry.createUnsafe(this)

    @Test fun cancellationDuringPingDropsResultAndRestartsAtFirstHost() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val calls = mutableListOf<String>()
            var samples = emptyMap<String, Double?>()
            backgroundScope.launch {
                lifecycle.pollPeers(listOf("a", "b"), false, ping = {
                    calls += it
                    if (calls.size == 1) runCatching { awaitCancellation() }
                    2.0
                }) { samples = it }
            }
            lifecycle.currentState = RESUMED
            runCurrent()
            lifecycle.currentState = STARTED
            runCurrent()
            assertEquals(listOf("a"), calls)
            assertEquals(emptyMap<String, Double?>(), samples)
            lifecycle.currentState = RESUMED
            runCurrent()
            assertEquals(listOf("a", "a", "b"), calls)
            assertEquals(mapOf("a" to 2.0, "b" to 2.0), samples)
            lifecycle.currentState = DESTROYED
            runCurrent()
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test fun pauseStopsDispatchAndResumeRefreshesOnce() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            lifecycle.currentState = RESUMED
            val hosts = listOf("a", "b")
            val calls = mutableListOf<Pair<Long, String>>()
            for (screen in listOf("sensor", "paths", "battery")) {
                backgroundScope.launch {
                    lifecycle.pollPeers(hosts, screen == "battery", ping = {
                        calls += currentTime to screen
                        1.0
                    }) {}
                }
            }
            backgroundScope.launch { lifecycle.pollClock { calls += currentTime to "clock" } }
            runCurrent()
            advanceTimeBy(500)
            lifecycle.currentState = STARTED
            runCurrent()
            advanceTimeBy(5_000)
            lifecycle.currentState = CREATED
            runCurrent()
            advanceTimeBy(120_000)
            lifecycle.currentState = RESUMED
            runCurrent()
            lifecycle.currentState = RESUMED
            runCurrent()
            advanceTimeBy(60_001)
            lifecycle.currentState = DESTROYED
            runCurrent()
            val hidden = calls.filter { it.first in 500L until 125_500L }
            val resumed = calls.filter { it.first >= 125_500L }
            println("hidden=${hidden.groupingBy { it.second }.eachCount()} recovery=${resumed.distinctBy { it.second }}")
            assertEquals(emptyList<Pair<Long, String>>(), hidden)
            fun times(screen: String) = resumed.filter { it.second == screen }.map { it.first }
            val regular = listOf(125_500L, 135_500L, 145_500L, 155_500L, 165_500L, 175_500L, 185_500L)
            assertEquals(regular.flatMap { listOf(it, it) }, times("sensor"))
            assertEquals(times("sensor"), times("paths"))
            assertEquals(listOf(125_500L, 125_500L, 185_500L, 185_500L), times("battery"))
            assertEquals((125_500L..185_500L step 1_000).toList(), times("clock"))
        } finally {
            Dispatchers.resetMain()
        }
    }
}
