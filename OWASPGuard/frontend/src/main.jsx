import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App.jsx'
import { AuthProvider } from './components/AuthContext.jsx'
import { DataRefreshProvider } from './components/DataRefreshContext.jsx'
import './index.css'

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <DataRefreshProvider>
          <App />
        </DataRefreshProvider>
      </AuthProvider>
    </BrowserRouter>
  </React.StrictMode>
)
