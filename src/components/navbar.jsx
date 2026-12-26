import { useState } from "react";
import { FaBars, FaXmark } from "react-icons/fa6";


const Navbar = () => {

    const [showMenu, setShowMenu] = useState(false);
  return (
    <nav className='fixed w-full z-50 bg-dark-100/90 backdrop-blur-sm py-4 px-8 shadow-lg'>
        <div className='container mx-auto flex justify-between items-center'>
            <div>
                <a href="a" className='text-3xl font-bold text-white'>
                    Shilpa
                    <span className="text-purple">Dinda</span>
                    <div className='w-4 h-4 bg-purple rounded-full'>
                    </div>
                </a>
            </div>
            <div className='hidden md:flex space-x-10'>
                <a href="#home"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>home</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a href="#about"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>about</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a href="#skills"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>skills</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a href="#projects"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>projects</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a href="#experience"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>experience</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a href="#contact"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>contact</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>
            </div>

            <div className='md:hidden'>
                {
                    showMenu ?
                    <FaXmark onClick={()=>setShowMenu(!showMenu)} className='text-2xl cursor-pointer'/>:
                    <FaBars onClick={()=>setShowMenu(!showMenu)} className='text-2xl cursor-pointer'/>
                }
        </div>
        </div>

        
        {/* Mobile menus*/}

        {
            showMenu && (
                <div className='md:hidden absolute top-20 left-0 w-full bg-dark-100/90 backdrop-blur-sm py-4 px-8 shadow-lg flex flex-col space-y-4 text-center justify-center items-center'>
                    <a onClick={()=>setShowMenu(!showMenu)} href="#about"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>about</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a onClick={()=>setShowMenu(!showMenu)} href="#skills"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>skills</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a onClick={()=>setShowMenu(!showMenu)} href="#projects"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>projects</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a onClick={()=>setShowMenu(!showMenu)} href="#experience"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>experience</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>

                <a onClick={()=>setShowMenu(!showMenu)} href="#contact"className="relative text-white/80 transition duration-300 hover:text-purple group">
                    <span>contact</span>
                    <span className="absolute left-0 -bottom-1 w-0 h-0.5 bg-purple transition-all duration-300 group-hover:w-full"></span>
                </a>
                </div>
           )
        }
    </nav>       
  )
}

export default Navbar