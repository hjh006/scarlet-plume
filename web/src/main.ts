import { createApp } from 'vue'
import App from './App.vue'
import { initializeTheme } from './appearance'
import './app.css'
import './console-theme.css'
import './desktop-theme.css'
import './console-redesign.css'

initializeTheme()
createApp(App).mount('#app')
