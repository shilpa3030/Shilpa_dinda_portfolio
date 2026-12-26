from abc import ABC, abstractmethod
import random

# ------------------ BASE CLASS ------------------
class EcoSim(ABC):
    def __init__(self, energylevel):
        self.__energylevel = energylevel

    @property
    def energylevel(self):
        return self.__energylevel

    def change_energy(self, amount):
        self.__energylevel += amount

    @abstractmethod
    def act(self, world):
        pass


# ------------------ PLANT ------------------
class Plant(EcoSim):
    def act(self, world):
        self.change_energy(2)
        print("Plant grows  | Energy:", self.energylevel)

    def move(self):
        pass


# ------------------ ANIMAL ------------------
class Animal(EcoSim, ABC):
    @abstractmethod
    def move(self):
        pass

    def eat(self, food_energy):
        self.change_energy(food_energy)  

    def act(self, world):
        self.move()
        self.change_energy(-1)           


# ------------------ HERBIVORE ------------------
class Herbivore(Animal):
    def move(self):
        print("Herbivore moves ")

    def act(self, world):
        super().act(world)

        plants = []
        for eco in world.eco_sim:
            if isinstance(eco, Plant):   
                plants.append(eco)

        if plants:
            plant = random.choice(plants)  
            world.eco_sim.remove(plant)
            self.eat(5)
            print("Herbivore ate a plant  | Energy:", self.energylevel)


# ------------------ CARNIVORE ------------------
class Carnivore(Animal):
    def move(self):
        print("Carnivore moves ")

    def act(self, world):
        super().act(world)

        prey = []
        for eco in world.eco_sim:
            if isinstance(eco, Herbivore):
                prey.append(eco)

        if prey:
            victim = random.choice(prey)   
            world.eco_sim.remove(victim)
            self.eat(10)
            print("Carnivore ate a herbivore  | Energy:", self.energylevel)


# ------------------ OMNIVORE ------------------
class Omnivore(Animal):
    def move(self):
        print("Omnivore moves ")

    def act(self, world):
        super().act(world)

        # Eat plant
        plants = []
        for eco in world.eco_sim:
            if isinstance(eco, Plant):   
                plants.append(eco)

        if plants:
            plant = random.choice(plants)
            world.eco_sim.remove(plant)
            self.eat(5)
            print("Omnivore ate a plant  | Energy:", self.energylevel)
            return  # eat only one thing per turn

        # Eat herbivore
        prey = []
        for eco in world.eco_sim:
            if isinstance(eco, Herbivore):
                prey.append(eco)

        if prey:
            victim = random.choice(prey)
            world.eco_sim.remove(victim)
            self.eat(10)
            print("Omnivore ate a herbivore  | Energy:", self.energylevel)


# ------------------ WORLD ------------------
class World:
    def __init__(self):
        self.eco_sim = []

    def add(self, eco):
        self.eco_sim.append(eco)

    def simulate(self, turns):
        for i in range(turns):
            print(f"\n------ Turn {i+1} ------")
            for eco in self.eco_sim[:]:   
                eco.act(self)

world = World()
world.add(Plant(5))
world.add(Herbivore(10))
world.add(Carnivore(15))
world.add(Omnivore(20))

world.simulate(3)