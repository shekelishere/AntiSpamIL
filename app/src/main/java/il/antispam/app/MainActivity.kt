package il.antispam.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import il.antispam.R

class MainActivity : ComponentActivity() {
    private var requestedTab by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        requestedTab = intent.getIntExtra(EXTRA_TAB, 0)
        val repo = Repo.get(this)
        setContent {
            AntiSpamTheme {
                AppScreen(repo, requestedTab)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        requestedTab = intent.getIntExtra(EXTRA_TAB, requestedTab)
    }

    companion object {
        const val EXTRA_TAB = "tab"
    }
}

private data class Tab(val title: Int, val icon: ImageVector)

@Composable
private fun AppScreen(repo: Repo, requestedTab: Int) {
    val tabs = listOf(
        Tab(R.string.tab_home, Icons.Filled.Home),
        Tab(R.string.tab_log, Icons.Filled.Email),
        Tab(R.string.tab_lists, Icons.Filled.Lock),
        Tab(R.string.tab_test, Icons.Filled.Search),
    )
    var selected by rememberSaveable(requestedTab) { mutableIntStateOf(requestedTab) }

    Scaffold(
        bottomBar = {
            NavigationBar {
                tabs.forEachIndexed { i, tab ->
                    NavigationBarItem(
                        selected = selected == i,
                        onClick = { selected = i },
                        icon = { Icon(tab.icon, contentDescription = null) },
                        label = { Text(stringResource(tab.title)) },
                    )
                }
            }
        },
    ) { padding ->
        val m = Modifier.padding(padding)
        when (selected) {
            0 -> HomeScreen(repo, m)
            1 -> LogScreen(repo, m)
            2 -> ListsScreen(repo, m)
            else -> TestScreen(repo, m)
        }
    }
}

private val Blue = Color(0xFF0038B8)   // flag blue

@Composable
fun AntiSpamTheme(content: @Composable () -> Unit) {
    val scheme = if (isSystemInDarkTheme()) {
        darkColorScheme(primary = Color(0xFF9DB5FF), secondary = Color(0xFF9DB5FF), error = Color(0xFFFFB4AB))
    } else {
        lightColorScheme(primary = Blue, secondary = Blue, error = Color(0xFFB3261E))
    }
    MaterialTheme(colorScheme = scheme, content = content)
}
