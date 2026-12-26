import { Routes, Route } from 'react-router-dom'
import Home from './pages/home.jsx'
import Navbar from './components/navbar.jsx'
import Footer from './components/footer.jsx'

const App = () => {
  return (
    <div>
      <Navbar />

      <Routes>
        <Route path="/" element={<Home />} />
      </Routes>

      <Footer />
    </div>
  )
}

export default App